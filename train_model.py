"""Train and evaluate the behavioral TF-IDF + Random Forest classifier and the
EMBER2024 Win64 PE LightGBM malware classifier.
"""

from __future__ import annotations

import argparse
from concurrent.futures import ProcessPoolExecutor, as_completed
from datetime import datetime, timezone
import gc
import json
import os
import tempfile
import time
import zipfile

import joblib
import lightgbm as lgb
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.metrics import (
    accuracy_score,
    average_precision_score,
    classification_report,
    f1_score,
    log_loss,
    precision_score,
    recall_score,
    roc_auc_score,
    roc_curve,
)
from sklearn.model_selection import StratifiedKFold, cross_validate, train_test_split
from sklearn.pipeline import FeatureUnion, Pipeline

import pe_features

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DEFAULT_DATASET_PATH = os.path.join(BASE_DIR, "dataset.csv")
DEFAULT_MODEL_PATH = os.path.join(BASE_DIR, "malware_model.pkl")
DEFAULT_EMBER_ZIP_PATH = r"C:\ThreatSandbox\EMBER2024\Win64_train.zip"
DEFAULT_EMBER_MODEL_PATH = os.path.join(BASE_DIR, "ember_model.pkl")


def build_pipeline() -> Pipeline:
    """Construct a word + character n-gram TF-IDF + Random Forest pipeline."""
    vectorizer = FeatureUnion(
        transformer_list=[
            (
                "word",
                TfidfVectorizer(
                    ngram_range=(1, 2),
                    sublinear_tf=True,
                    lowercase=True,
                    token_pattern=r"(?u)\b[\w.\\/:-]+\b",
                ),
            ),
            (
                "char",
                TfidfVectorizer(
                    analyzer="char_wb",
                    ngram_range=(3, 5),
                    sublinear_tf=True,
                    lowercase=True,
                    min_df=2,
                ),
            ),
        ]
    )
    classifier = RandomForestClassifier(
        n_estimators=200,
        class_weight="balanced",
        random_state=42,
    )
    return Pipeline([("features", vectorizer), ("classifier", classifier)])


def train_and_evaluate(
    dataset_path: str = DEFAULT_DATASET_PATH,
    model_path: str = DEFAULT_MODEL_PATH,
) -> dict:
    """Load behavioral dataset, run 5-fold stratified CV + holdout split, fit final model, and save."""
    df = pd.read_csv(dataset_path).dropna(subset=["log_text", "label"])
    features = df["log_text"].astype(str)
    labels = df["label"].astype(int)

    cv = StratifiedKFold(n_splits=5, shuffle=True, random_state=42)
    cv_scores = cross_validate(
        build_pipeline(),
        features,
        labels,
        cv=cv,
        scoring=("accuracy", "precision", "recall", "f1"),
    )

    x_train, x_test, y_train, y_test = train_test_split(
        features, labels, test_size=0.25, stratify=labels, random_state=42
    )
    eval_model = build_pipeline()
    eval_model.fit(x_train, y_train)
    y_pred = eval_model.predict(x_test)
    holdout_report = classification_report(y_test, y_pred, digits=4)

    final_pipeline = build_pipeline()
    final_pipeline.fit(features, labels)
    joblib.dump(final_pipeline, model_path)

    return {
        "samples": len(df),
        "benign_count": int((labels == 0).sum()),
        "malicious_count": int((labels == 1).sum()),
        "cv_accuracy": float(cv_scores["test_accuracy"].mean()),
        "cv_precision": float(cv_scores["test_precision"].mean()),
        "cv_recall": float(cv_scores["test_recall"].mean()),
        "cv_f1": float(cv_scores["test_f1"].mean()),
        "holdout_report": holdout_report,
        "model_path": model_path,
    }


def _featurize_zip_member(args: tuple[str, str, str, int]) -> tuple[int, str, str, int, int, int]:
    """Worker: extract one weekly JSONL file from Win64_train.zip into .npy shards."""
    zip_path, member_name, out_dir, idx = args
    rows: list[np.ndarray] = []
    labels: list[int] = []

    with zipfile.ZipFile(zip_path, "r") as zf:
        with zf.open(member_name, "r") as fh:
            for line in fh:
                if not line.strip():
                    continue
                rec = json.loads(line)
                lbl = rec.get("label")
                if lbl not in (0, 1):
                    continue
                rows.append(pe_features.vectorize_ember_record(rec))
                labels.append(int(lbl))

    x_arr = np.vstack(rows).astype(np.float32) if rows else np.empty((0, pe_features.FEATURE_DIM), dtype=np.float32)
    y_arr = np.asarray(labels, dtype=np.int32)

    x_path = os.path.join(out_dir, f"X_{idx:03d}.npy")
    y_path = os.path.join(out_dir, f"y_{idx:03d}.npy")
    np.save(x_path, x_arr)
    np.save(y_path, y_arr)

    pos = int((y_arr == 1).sum())
    neg = int((y_arr == 0).sum())
    return idx, x_path, y_path, len(y_arr), neg, pos


class NpyShardSequence(lgb.Sequence):
    """Memory-efficient LightGBM Sequence streaming rows from disk-backed .npy shards."""

    def __init__(self, x_paths: list[str], lengths: list[int], batch_size: int = 20000):
        self.x_paths = x_paths
        self.lengths = lengths
        self.batch_size = batch_size
        self.cum_lengths = np.cumsum(lengths)
        self.total_rows = int(self.cum_lengths[-1]) if len(lengths) else 0
        self._mmaps = [np.load(p, mmap_mode="r") for p in x_paths]

    def __len__(self) -> int:
        return self.total_rows

    def __getitem__(self, idx):
        if isinstance(idx, slice):
            start, stop, step = idx.indices(self.total_rows)
            if step != 1:
                indices = np.arange(start, stop, step, dtype=np.int64)
                return self._gather_indices(indices)
            return self._slice_range(start, stop)
        if isinstance(idx, (list, np.ndarray)):
            return self._gather_indices(np.asarray(idx, dtype=np.int64))
        i = int(idx)
        if i < 0:
            i += self.total_rows
        shard_i = int(np.searchsorted(self.cum_lengths, i, side="right"))
        prev = int(self.cum_lengths[shard_i - 1]) if shard_i > 0 else 0
        return self._mmaps[shard_i][i - prev].astype(np.float64)

    def _slice_range(self, start: int, stop: int) -> np.ndarray:
        if start >= stop:
            return np.empty((0, pe_features.FEATURE_DIM), dtype=np.float64)
        out = np.empty((stop - start, pe_features.FEATURE_DIM), dtype=np.float64)
        cursor = 0
        pos = start
        shard_i = int(np.searchsorted(self.cum_lengths, start, side="right"))
        while pos < stop:
            prev = int(self.cum_lengths[shard_i - 1]) if shard_i > 0 else 0
            local_start = pos - prev
            take = min(stop - pos, self.lengths[shard_i] - local_start)
            out[cursor : cursor + take] = self._mmaps[shard_i][local_start : local_start + take]
            cursor += take
            pos += take
            shard_i += 1
        return out

    def _gather_indices(self, indices: np.ndarray) -> np.ndarray:
        out = np.empty((len(indices), pe_features.FEATURE_DIM), dtype=np.float64)
        shard_ids = np.searchsorted(self.cum_lengths, indices, side="right")
        for s_id in np.unique(shard_ids):
            mask = shard_ids == s_id
            prev = int(self.cum_lengths[s_id - 1]) if s_id > 0 else 0
            out[mask] = self._mmaps[s_id][indices[mask] - prev]
        return out

    def close(self) -> None:
        """Close all open numpy memmap handles so Windows temp cleanup succeeds."""
        for mm in self._mmaps:
            try:
                if getattr(mm, "_mmap", None) is not None:
                    mm._mmap.close()
            except Exception:
                pass
        self._mmaps.clear()


def _tpr_at_fpr(y_true: np.ndarray, y_prob: np.ndarray, target_fpr: float) -> tuple[float, float]:
    fpr, tpr, thresholds = roc_curve(y_true, y_prob)
    valid = np.where(fpr <= target_fpr)[0]
    if len(valid) == 0:
        return 0.0, 1.0
    best_idx = int(valid[-1])
    return float(tpr[best_idx]), float(thresholds[best_idx])


def train_ember2024_model(
    ember_zip_path: str = DEFAULT_EMBER_ZIP_PATH,
    ember_model_path: str = DEFAULT_EMBER_MODEL_PATH,
    workers: int | None = None,
    val_weeks: int = 8,
    max_rounds: int = 1200,
) -> dict:
    """Train and temporally validate a LightGBM classifier on EMBER2024 Win64_train.zip."""
    if not os.path.isfile(ember_zip_path):
        raise FileNotFoundError(f"EMBER2024 dataset archive not found: {ember_zip_path}")

    t_start = time.time()
    with zipfile.ZipFile(ember_zip_path, "r") as zf:
        members = sorted(n for n in zf.namelist() if n.endswith(".jsonl"))

    if len(members) <= val_weeks:
        raise ValueError(f"Expected > {val_weeks} weekly shards, found {len(members)}")

    if workers is None:
        workers = min(10, max(1, (os.cpu_count() or 4) - 2))

    print(f"[EMBER2024] Found {len(members)} weekly shards in {ember_zip_path}.")
    print(f"[EMBER2024] Extracting {pe_features.FEATURE_DIM} PE features using {workers} worker processes...")

    lgb_params = {
        "objective": "binary",
        "metric": ["binary_logloss", "auc"],
        "boosting_type": "gbdt",
        "num_leaves": 127,
        "min_data_in_leaf": 100,
        "learning_rate": 0.05,
        "feature_fraction": 0.8,
        "bagging_fraction": 0.8,
        "bagging_freq": 1,
        "lambda_l1": 0.5,
        "lambda_l2": 1.0,
        "max_bin": 255,
        "n_jobs": os.cpu_count() or 8,
        "seed": 42,
        "verbose": -1,
    }

    with tempfile.TemporaryDirectory(prefix="ember2024_shards_") as tmp_dir:
        tasks = [(ember_zip_path, m, tmp_dir, i) for i, m in enumerate(members)]
        shard_results: list[tuple[int, str, str, int, int, int]] = []

        t_ext = time.time()
        with ProcessPoolExecutor(max_workers=workers) as pool:
            futures = {pool.submit(_featurize_zip_member, t): t[3] for t in tasks}
            done_cnt = 0
            for fut in as_completed(futures):
                res = fut.result()
                shard_results.append(res)
                done_cnt += 1
                if done_cnt % 10 == 0 or done_cnt == len(tasks):
                    print(f"[EMBER2024] Featurized {done_cnt}/{len(tasks)} shards ({time.time() - t_ext:.1f}s)")

        shard_results.sort(key=lambda r: r[0])
        x_paths = [r[1] for r in shard_results]
        y_paths = [r[2] for r in shard_results]
        lengths = [r[3] for r in shard_results]
        total_neg = sum(r[4] for r in shard_results)
        total_pos = sum(r[5] for r in shard_results)
        total_samples = sum(lengths)

        print(
            f"[EMBER2024] Extraction complete: {total_samples:,} samples "
            f"({total_neg:,} benign, {total_pos:,} malicious) in {time.time() - t_ext:.1f}s"
        )

        # Chronological temporal split: earlier weeks -> train, final val_weeks -> holdout
        split_idx = len(shard_results) - val_weeks
        train_x_paths, val_x_paths = x_paths[:split_idx], x_paths[split_idx:]
        train_y_paths, val_y_paths = y_paths[:split_idx], y_paths[split_idx:]
        train_lengths, val_lengths = lengths[:split_idx], lengths[split_idx:]

        y_train = np.concatenate([np.load(p) for p in train_y_paths])
        y_val = np.concatenate([np.load(p) for p in val_y_paths])

        print(
            f"[EMBER2024] Temporal Split -- Train weeks 0..{split_idx - 1}: {len(y_train):,} samples | "
            f"Future Holdout weeks {split_idx}..{len(shard_results) - 1}: {len(y_val):,} samples"
        )

        train_seq = NpyShardSequence(train_x_paths, train_lengths, batch_size=20000)
        val_seq = NpyShardSequence(val_x_paths, val_lengths, batch_size=20000)

        train_ds = lgb.Dataset(train_seq, label=y_train, params={"max_bin": 255}, free_raw_data=True)
        val_ds = lgb.Dataset(val_seq, label=y_val, reference=train_ds, free_raw_data=True)

        t_val_train = time.time()
        print(f"[EMBER2024] Training temporal validation LightGBM booster (up to {max_rounds} rounds)...")
        val_booster = lgb.train(
            lgb_params,
            train_ds,
            num_boost_round=max_rounds,
            valid_sets=[val_ds],
            valid_names=["temporal_holdout"],
            callbacks=[
                lgb.early_stopping(stopping_rounds=50, verbose=False),
                lgb.log_evaluation(period=100),
            ],
        )
        best_iter = int(val_booster.best_iteration or max_rounds)
        print(f"[EMBER2024] Temporal validation stopped at best_iteration={best_iter} ({time.time() - t_val_train:.1f}s)")

        # Predict on temporal holdout shards
        val_probs_parts = []
        for vp in val_x_paths:
            x_part = np.load(vp)
            val_probs_parts.append(val_booster.predict(x_part, num_iteration=best_iter))
        y_val_prob = np.concatenate(val_probs_parts)
        y_val_pred = (y_val_prob >= 0.5).astype(np.int32)

        roc_auc = float(roc_auc_score(y_val, y_val_prob))
        pr_auc = float(average_precision_score(y_val, y_val_prob))
        val_logloss = float(log_loss(y_val, y_val_prob))
        val_acc = float(accuracy_score(y_val, y_val_pred))
        val_prec = float(precision_score(y_val, y_val_pred))
        val_rec = float(recall_score(y_val, y_val_pred))
        val_f1 = float(f1_score(y_val, y_val_pred))
        tpr_1pct, thr_1pct = _tpr_at_fpr(y_val, y_val_prob, 0.01)
        tpr_01pct, thr_01pct = _tpr_at_fpr(y_val, y_val_prob, 0.001)
        holdout_report = classification_report(y_val, y_val_pred, digits=4)

        print(
            f"[EMBER2024] Temporal Holdout Metrics -- "
            f"ROC-AUC: {roc_auc:.5f}, PR-AUC: {pr_auc:.5f}, Acc: {val_acc:.4f}, "
            f"Prec: {val_prec:.4f}, Rec: {val_rec:.4f}, F1: {val_f1:.4f}, "
            f"TPR@1%FPR: {tpr_1pct:.4f}, TPR@0.1%FPR: {tpr_01pct:.4f}"
        )

        # Free validation dataset before full training on all 52 weeks
        train_seq.close()
        val_seq.close()
        del train_ds, val_ds, train_seq, val_seq, val_booster, y_train
        gc.collect()

        # Final production fit on ALL 52 weeks (~1.04M samples)
        final_rounds = max(best_iter, 600)
        print(f"[EMBER2024] Training final production booster on ALL {total_samples:,} samples ({final_rounds} rounds)...")
        t_full = time.time()
        y_all = np.concatenate([np.load(p) for p in y_paths])
        all_seq = NpyShardSequence(x_paths, lengths, batch_size=20000)
        all_ds = lgb.Dataset(all_seq, label=y_all, params={"max_bin": 255}, free_raw_data=True)
        final_booster = lgb.train(
            lgb_params,
            all_ds,
            num_boost_round=final_rounds,
            callbacks=[lgb.log_evaluation(period=200)],
        )
        all_seq.close()
        del all_ds, all_seq, y_all
        gc.collect()
        print(f"[EMBER2024] Final training finished in {time.time() - t_full:.1f}s")

        metrics = {
            "dataset": os.path.basename(ember_zip_path),
            "shards": len(shard_results),
            "samples": int(total_samples),
            "benign_count": int(total_neg),
            "malicious_count": int(total_pos),
            "feature_dim": pe_features.FEATURE_DIM,
            "train_weeks": f"0..{split_idx - 1}",
            "holdout_weeks": f"{split_idx}..{len(shard_results) - 1}",
            "holdout_samples": int(len(y_val)),
            "best_iteration": best_iter,
            "final_rounds": final_rounds,
            "holdout_roc_auc": roc_auc,
            "holdout_pr_auc": pr_auc,
            "holdout_logloss": val_logloss,
            "holdout_accuracy": val_acc,
            "holdout_precision": val_prec,
            "holdout_recall": val_rec,
            "holdout_f1": val_f1,
            "tpr_at_1pct_fpr": tpr_1pct,
            "threshold_at_1pct_fpr": thr_1pct,
            "tpr_at_0_1pct_fpr": tpr_01pct,
            "threshold_at_0_1pct_fpr": thr_01pct,
            "holdout_report": holdout_report,
            "total_elapsed_sec": round(time.time() - t_start, 2),
        }

        bundle = {
            "model_type": "LightGBM_EMBER2024_Win64",
            "booster_str": final_booster.model_to_string(),
            "feature_dim": pe_features.FEATURE_DIM,
            "trained_at": datetime.now(timezone.utc).isoformat(),
            "metrics": metrics,
        }
        joblib.dump(bundle, ember_model_path, compress=3)
        print(f"[EMBER2024] Saved production bundle to {ember_model_path} (total time: {time.time() - t_start:.1f}s)")
        return metrics


def main() -> None:
    parser = argparse.ArgumentParser(description="Train Threat Sandbox ML classifiers.")
    parser.add_argument("--dataset", default=DEFAULT_DATASET_PATH, help="Behavioral telemetry CSV path")
    parser.add_argument("--model", default=DEFAULT_MODEL_PATH, help="Behavioral model output path")
    parser.add_argument("--ember-zip", default=DEFAULT_EMBER_ZIP_PATH, help="EMBER2024 Win64_train.zip path")
    parser.add_argument("--ember-model", default=DEFAULT_EMBER_MODEL_PATH, help="EMBER2024 LightGBM bundle output path")
    parser.add_argument("--workers", type=int, default=None, help="Worker processes for EMBER2024 featurization")
    parser.add_argument("--skip-behavioral", action="store_true", help="Skip behavioral TF-IDF + RF training")
    parser.add_argument("--skip-ember", action="store_true", help="Skip EMBER2024 PE training")
    args = parser.parse_args()

    if not args.skip_behavioral:
        print("Loading behavioral dataset and evaluating classifier...")
        beh_metrics = train_and_evaluate(args.dataset, args.model)
        print(
            f"Behavioral Dataset: {beh_metrics['samples']} rows "
            f"({beh_metrics['benign_count']} benign, {beh_metrics['malicious_count']} malicious)"
        )
        print(
            f"5-Fold Stratified CV -- "
            f"Accuracy: {beh_metrics['cv_accuracy']:.4f}, "
            f"Precision: {beh_metrics['cv_precision']:.4f}, "
            f"Recall: {beh_metrics['cv_recall']:.4f}, "
            f"F1: {beh_metrics['cv_f1']:.4f}"
        )
        print("\nBehavioral Holdout Split (25% test) Classification Report:\n" + beh_metrics["holdout_report"])
        print(f"Behavioral model saved to: {beh_metrics['model_path']}\n")

    if not args.skip_ember:
        ember_metrics = train_ember2024_model(
            ember_zip_path=args.ember_zip,
            ember_model_path=args.ember_model,
            workers=args.workers,
        )
        print("\nEMBER2024 Temporal Holdout Classification Report:\n" + ember_metrics["holdout_report"])


if __name__ == "__main__":
    main()
