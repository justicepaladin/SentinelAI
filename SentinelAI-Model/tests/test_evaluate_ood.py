"""Small end-to-end checks with a deterministic stand-in autoencoder."""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from importlib.util import find_spec
from io import StringIO
from pathlib import Path
from unittest.mock import patch

import numpy as np
import pandas as pd
from sklearn.preprocessing import MinMaxScaler

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import evaluate_ood  # noqa: E402


# Contract copied from sentinel_scaler.save.feature_names_in_, without loading
# model artifacts or accessing either real-data directory in these tests.
SCALER_FEATURES = [
    "Destination Port", "Flow Duration", "Total Fwd Packets", "Total Backward Packets",
    "Total Length of Fwd Packets", "Total Length of Bwd Packets",
    "Fwd Packet Length Max", "Fwd Packet Length Min", "Fwd Packet Length Mean",
    "Fwd Packet Length Std", "Bwd Packet Length Max", "Bwd Packet Length Min",
    "Bwd Packet Length Mean", "Bwd Packet Length Std", "Flow Bytes/s", "Flow Packets/s",
    "Flow IAT Mean", "Flow IAT Std", "Flow IAT Max", "Flow IAT Min",
    "Fwd IAT Total", "Fwd IAT Mean", "Fwd IAT Std", "Fwd IAT Max", "Fwd IAT Min",
    "Bwd IAT Total", "Bwd IAT Mean", "Bwd IAT Std", "Bwd IAT Max", "Bwd IAT Min",
    "Fwd PSH Flags", "Bwd PSH Flags", "Fwd URG Flags", "Bwd URG Flags",
    "Fwd Header Length", "Bwd Header Length", "Fwd Packets/s", "Bwd Packets/s",
    "Min Packet Length", "Max Packet Length", "Packet Length Mean", "Packet Length Std",
    "Packet Length Variance", "FIN Flag Count", "SYN Flag Count", "RST Flag Count",
    "PSH Flag Count", "ACK Flag Count", "URG Flag Count", "CWE Flag Count", "ECE Flag Count",
    "Down/Up Ratio", "Average Packet Size", "Avg Fwd Segment Size", "Avg Bwd Segment Size",
    "Fwd Header Length.1", "Fwd Avg Bytes/Bulk", "Fwd Avg Packets/Bulk", "Fwd Avg Bulk Rate",
    "Bwd Avg Bytes/Bulk", "Bwd Avg Packets/Bulk", "Bwd Avg Bulk Rate",
    "Subflow Fwd Packets", "Subflow Fwd Bytes", "Subflow Bwd Packets", "Subflow Bwd Bytes",
    "Init_Win_bytes_forward", "Init_Win_bytes_backward", "act_data_pkt_fwd",
    "min_seg_size_forward", "Active Mean", "Active Std", "Active Max", "Active Min",
    "Idle Mean", "Idle Std", "Idle Max", "Idle Min",
]


class ZeroReconstructionModel:
    def predict(self, values: np.ndarray, **_: object) -> np.ndarray:
        return np.zeros_like(values)


class EvaluationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.cic = self.root / "cic"
        self.cic.mkdir()
        self.scaler = MinMaxScaler().fit(
            pd.DataFrame([[0, 0], [1, 1]], columns=["A", "B"])
        )
        self.model = ZeroReconstructionModel()

    def test_main_keeps_monday_out_of_holdout_and_writes_comparison(self) -> None:
        pd.DataFrame({"A": [0], "B": [0], "Label": ["BENIGN"]}).to_csv(
            self.cic / "Monday-WorkingHours.csv", index=False
        )
        pd.DataFrame({
            "A": [0, 1, 0, 1, float("inf")],
            "B": [0, 1, 0, 1, 0],
            "Label": ["BENIGN", "DoS", "DDoS", "BENIGN", "BENIGN"],
        }).to_csv(self.cic / "Tuesday-WorkingHours.csv", index=False)
        external = self.root / "unsw_equivalent.csv"
        pd.DataFrame({"A": [0, 1], "B": [0, 1], "label": [0.0, 1.0]}).to_csv(
            external, index=False
        )
        output = self.root / "output"
        with patch.object(
            evaluate_ood, "load_assets",
            return_value=(self.model, self.scaler, ["A", "B"]),
        ):
            self.assertEqual(evaluate_ood.main([
                "--cic-dir", str(self.cic),
                "--external-csv", str(external),
                "--output-dir", str(output),
                "--chunksize", "2",
            ]), 0)

        metrics = pd.read_csv(output / "metrics.csv").set_index("dataset")
        holdout = metrics.loc["CIC held-out aggregate"]
        self.assertEqual((holdout.tn, holdout.fp, holdout.fn, holdout.tp),
                         (1, 1, 1, 1))
        self.assertEqual(holdout.invalid_rows, 1)
        self.assertFalse(any("Monday" in name for name in metrics.index))
        self.assertEqual(metrics.loc["External aggregate", "tp"], 1)
        self.assertEqual(len(pd.read_csv(output / "confusion_matrices.csv")), 16)
        self.assertTrue((output / "evaluation.json").is_file())
        metadata = json.loads((output / "evaluation.json").read_text())
        self.assertEqual(metadata["threshold_mse"], evaluate_ood.DEPLOYED_THRESHOLD)
        self.assertNotIn("critical_fp", metrics.columns)
        self.assertEqual(
            metadata["comparison_png_written"],
            (output / "confusion_matrices.png").is_file(),
        )

    def test_two_thresholds_use_alert_for_matrix_and_critical_for_blocking(self) -> None:
        # With equal A/B coordinates, the MSE is A². Values of 0.25 and 0.5
        # land exactly on the alert and critical boundaries, respectively.
        for day, levels, labels in (
            ("Tuesday", [0, 0.25, 0.375, 0.5, 0.25], ["BENIGN"] * 4 + ["DoS"]),
            ("Wednesday", [1, 0.5, 1, 0.375], ["BENIGN"] + ["DDoS"] * 3),
        ):
            pd.DataFrame({"A": levels, "B": levels, "Label": labels}).to_csv(
                self.cic / f"{day}-WorkingHours.csv", index=False
            )
        output = self.root / "reports"
        plot = self.root / "docs" / "confusion_matrices.png"
        plot_args = ["--plot-path", str(plot)] if find_spec("matplotlib") else []
        summary = StringIO()
        with patch.object(
            evaluate_ood, "load_assets",
            return_value=(self.model, self.scaler, ["A", "B"]),
        ), redirect_stdout(summary):
            self.assertEqual(evaluate_ood.main([
                "--cic-dir", str(self.cic), "--output-dir", str(output),
                "--threshold", "0.0625", "--critical-threshold", "0.25",
                "--chunksize", "2", *plot_args,
            ]), 0)

        dataset = "CIC held-out aggregate"
        metrics = pd.read_csv(output / "metrics.csv").set_index("dataset").loc[dataset]
        self.assertEqual(metrics.threshold_mse, 0.0625)
        self.assertEqual(metrics.critical_threshold_mse, 0.25)
        self.assertEqual((metrics.critical_tp, metrics.critical_fp), (2, 2))
        self.assertAlmostEqual(metrics.critical_recall, 1 / 2)
        self.assertAlmostEqual(metrics.critical_false_positive_rate, 2 / 5)
        self.assertAlmostEqual(metrics.alert_fp_escalation_rate, 2 / 3)
        for pattern in (r"50(?:\.0+)?%", r"40(?:\.0+)?%", r"66\.6[67]\d*%"):
            self.assertRegex(summary.getvalue(), pattern)

        matrices = pd.read_csv(output / "confusion_matrices.csv")
        matrix = matrices[matrices.dataset == dataset].set_index(["actual", "predicted"])
        self.assertEqual(matrix["count"].to_dict(), {
            ("benign", "benign"): 2, ("benign", "attack"): 3,
            ("attack", "benign"): 1, ("attack", "attack"): 3,
        })
        self.assertEqual(
            json.loads((output / "evaluation.json").read_text())["critical_threshold_mse"],
            0.25,
        )
        if plot_args:
            self.assertTrue(plot.read_bytes().startswith(b"\x89PNG\r\n\x1a\n"))

    def test_rejects_nonfinite_or_non_increasing_critical_threshold(self) -> None:
        for value in ("nan", "inf", "-1", "0.125", "0.25"):
            with self.subTest(critical=value), self.assertRaisesRegex(ValueError, "critical"):
                evaluate_ood.main([
                    "--cic-dir", str(self.cic), "--threshold", "0.25",
                    "--critical-threshold", value,
                ])

    def test_interpolated_thresholds_retain_precision_when_compared_to_mse(self) -> None:
        path = self.cic / "Tuesday-WorkingHours.csv"
        pd.DataFrame({
            "A": [0.25, 0.5], "B": [0.25, 0.5], "Label": ["BENIGN", "DoS"],
        }).to_csv(path, index=False)
        # Interpolated cutoffs can be closer to an observed MSE than a float32 step.
        result = evaluate_ood.evaluate_file(
            path, model=self.model, scaler=self.scaler, expected=["A", "B"],
            threshold=float(np.nextafter(0.0625, 0)),
            critical_threshold=float(np.nextafter(0.25, 1)),
            chunksize=2, batch_size=2, sample_fraction=1, seed=42, external=False,
        )
        self.assertEqual((result.fp, result.tp), (1, 1))
        self.assertEqual((result.critical_fp, result.critical_tp), (0, 0))

    def test_rejects_raw_unsw_schema_instead_of_imputing_missing_features(self) -> None:
        raw_unsw = self.root / "unsw_raw.csv"
        pd.DataFrame({"dur": [1], "proto": ["tcp"], "label": [1]}).to_csv(
            raw_unsw, index=False
        )
        with self.assertRaisesRegex(ValueError, "incompatible feature schemas"):
            evaluate_ood.evaluate_file(
                raw_unsw, model=self.model, scaler=self.scaler,
                expected=["A", "B"], threshold=0.5, chunksize=2,
                batch_size=2, sample_fraction=1.0, seed=42, external=True,
            )

    def test_f1_is_undefined_when_a_sample_has_no_attacks(self) -> None:
        result = evaluate_ood.Result(
            dataset="benign-only", group="cic_holdout", source="test",
            evaluated_rows=3, tn=2, fp=1,
        )
        metrics = result.as_metrics(0.5)
        self.assertIsNone(metrics["recall"])
        self.assertIsNone(metrics["f1"])
        self.assertEqual(metrics["false_positive_rate"], 1 / 3)

    def test_complete_external_map_aligns_named_features(self) -> None:
        external = self.root / "mapped.csv"
        pd.DataFrame({
            "b_ext": [0, 1], "label": [0, 1], "a_ext": [0, 1],
        }).to_csv(external, index=False)
        mapping_file = self.root / "mapping.json"
        mapping_file.write_text('{"A": "a_ext", "B": "b_ext"}')
        mapping = evaluate_ood.load_feature_map(mapping_file, ["A", "B"])
        result = evaluate_ood.evaluate_file(
            external, model=self.model, scaler=self.scaler,
            expected=["A", "B"], threshold=0.5, chunksize=1,
            batch_size=2, sample_fraction=1.0, seed=42, external=True,
            feature_map=mapping,
        )
        self.assertEqual((result.tn, result.tp, result.fp, result.fn),
                         (1, 1, 0, 0))

    def test_dataset_maps_cover_and_align_all_78_scaler_features(self) -> None:
        unsw_aliases = {
            "Destination Port": "Dst Port",
            "Total Fwd Packets": "Total Fwd Packet",
            "Total Backward Packets": "Total Bwd packets",
            "Total Length of Fwd Packets": "Total Length of Fwd Packet",
            "Total Length of Bwd Packets": "Total Length of Bwd Packet",
            "Min Packet Length": "Packet Length Min",
            "Max Packet Length": "Packet Length Max",
            "CWE Flag Count": "CWR Flag Count",
            "Avg Fwd Segment Size": "Fwd Segment Size Avg",
            "Avg Bwd Segment Size": "Bwd Segment Size Avg",
            "Fwd Header Length.1": "Fwd Header Length",
            "Fwd Avg Bytes/Bulk": "Fwd Bytes/Bulk Avg",
            "Fwd Avg Packets/Bulk": "Fwd Packet/Bulk Avg",
            "Fwd Avg Bulk Rate": "Fwd Bulk Rate Avg",
            "Bwd Avg Bytes/Bulk": "Bwd Bytes/Bulk Avg",
            "Bwd Avg Packets/Bulk": "Bwd Packet/Bulk Avg",
            "Bwd Avg Bulk Rate": "Bwd Bulk Rate Avg",
            "Init_Win_bytes_forward": "FWD Init Win Bytes",
            "Init_Win_bytes_backward": "Bwd Init Win Bytes",
            "act_data_pkt_fwd": "Fwd Act Data Pkts",
            "min_seg_size_forward": "Fwd Seg Size Min",
        }
        cse_aliases = {
            "Destination Port": "Dst Port",
            "Total Fwd Packets": "Tot Fwd Pkts",
            "Total Backward Packets": "Tot Bwd Pkts",
            "Total Length of Fwd Packets": "TotLen Fwd Pkts",
            "Total Length of Bwd Packets": "TotLen Bwd Pkts",
            "Flow Bytes/s": "Flow Byts/s", "Flow Packets/s": "Flow Pkts/s",
            "Fwd IAT Total": "Fwd IAT Tot", "Bwd IAT Total": "Bwd IAT Tot",
            "Fwd Header Length": "Fwd Header Len", "Fwd Header Length.1": "Fwd Header Len",
            "Bwd Header Length": "Bwd Header Len", "Fwd Packets/s": "Fwd Pkts/s",
            "Bwd Packets/s": "Bwd Pkts/s", "Min Packet Length": "Pkt Len Min",
            "Max Packet Length": "Pkt Len Max", "Packet Length Mean": "Pkt Len Mean",
            "Packet Length Std": "Pkt Len Std", "Packet Length Variance": "Pkt Len Var",
            "Average Packet Size": "Pkt Size Avg", "Avg Fwd Segment Size": "Fwd Seg Size Avg",
            "Avg Bwd Segment Size": "Bwd Seg Size Avg",
            "Subflow Fwd Packets": "Subflow Fwd Pkts", "Subflow Fwd Bytes": "Subflow Fwd Byts",
            "Subflow Bwd Packets": "Subflow Bwd Pkts", "Subflow Bwd Bytes": "Subflow Bwd Byts",
            "Init_Win_bytes_forward": "Init Fwd Win Byts",
            "Init_Win_bytes_backward": "Init Bwd Win Byts",
            "act_data_pkt_fwd": "Fwd Act Data Pkts", "min_seg_size_forward": "Fwd Seg Size Min",
        }
        for direction in ("Fwd", "Bwd"):
            for statistic in ("Max", "Min", "Mean", "Std"):
                cse_aliases[f"{direction} Packet Length {statistic}"] = (
                    f"{direction} Pkt Len {statistic}"
                )
            cse_aliases.update({
                f"{direction} Avg Bytes/Bulk": f"{direction} Byts/b Avg",
                f"{direction} Avg Packets/Bulk": f"{direction} Pkts/b Avg",
                f"{direction} Avg Bulk Rate": f"{direction} Blk Rate Avg",
            })
        for flag in ("FIN", "SYN", "RST", "PSH", "ACK", "URG", "ECE"):
            cse_aliases[f"{flag} Flag Count"] = f"{flag} Flag Cnt"

        self.assertEqual(len(SCALER_FEATURES), 78)
        for filename, aliases in (
            ("cic_unsw_nb15.json", unsw_aliases), ("cse_cic_ids2018.json", cse_aliases),
        ):
            with self.subTest(dataset=filename):
                mapping = evaluate_ood.load_feature_map(
                    evaluate_ood.HERE / "feature_maps" / filename, SCALER_FEATURES,
                )
                self.assertEqual(mapping, {name: aliases.get(name, name) for name in SCALER_FEATURES})
                self.assertEqual(len(set(mapping.values())), 77)
                values = {name: i for i, name in enumerate(dict.fromkeys(mapping.values()), 1)}
                # Reverse the external schema to catch accidental positional alignment.
                frame = pd.DataFrame({name: [value, 0] for name, value in reversed(values.items())})
                frame["Label"] = ["DoS", "Benign"]
                path = self.root / f"{filename}.csv"
                frame.to_csv(path, index=False)
                scaler = MinMaxScaler().fit(pd.DataFrame(
                    [[0] * 78, [100] * 78], columns=SCALER_FEATURES,
                ))
                with patch.object(scaler, "transform", wraps=scaler.transform) as transform:
                    result = evaluate_ood.evaluate_file(
                        path, model=self.model, scaler=scaler, expected=SCALER_FEATURES,
                        threshold=0.01, chunksize=2, batch_size=2, sample_fraction=1,
                        seed=42, external=True, external_label="Label", feature_map=mapping,
                    )
                aligned = transform.call_args.args[0]
                self.assertEqual(aligned.columns.tolist(), SCALER_FEATURES)
                np.testing.assert_array_equal(
                    aligned.iloc[0].to_numpy(), [values[mapping[name]] for name in SCALER_FEATURES],
                )
                self.assertEqual(aligned.iloc[0]["Fwd Header Length"],
                                 aligned.iloc[0]["Fwd Header Length.1"])
                self.assertEqual((result.tn, result.fp, result.fn, result.tp), (1, 0, 0, 1))

    def test_repeated_headers_and_nonnumeric_rows_are_invalid(self) -> None:
        path = self.root / "headers.csv"
        pd.DataFrame({
            "A": [0, "A", 0, 0, "broken", 1],
            "B": [0, "B", 0, 0, 1, 1],
            "Label": [" bEnIgN ", "Label", "nOrMaL", "Label", "DoS", "DoS"],
        }).to_csv(path, index=False)
        for external in (True, False):
            with self.subTest(external=external):
                result = evaluate_ood.evaluate_file(
                    path, model=self.model, scaler=self.scaler, expected=["A", "B"],
                    threshold=0.5, chunksize=2, batch_size=2, sample_fraction=1,
                    seed=42, external=external, external_label="Label",
                )
                self.assertEqual((result.source_rows, result.sampled_rows), (6, 6))
                self.assertEqual((result.invalid_rows, result.evaluated_rows), (3, 3))
                self.assertEqual((result.tn, result.fp, result.fn, result.tp), (2, 0, 0, 1))

    def test_benign_aliases_binary_labels_and_missing_labels(self) -> None:
        actual, valid = evaluate_ood.parse_labels(pd.Series([
            "Benign", "NORMAL", "0", 0.0, 1.0, "DoS", " Label ", None, " ",
        ]), external=True)
        np.testing.assert_array_equal(actual, [0, 0, 0, 0, 1, 1, 0, 0, 0])
        np.testing.assert_array_equal(valid, [True] * 6 + [False] * 3)

    def test_local_recalibration_compares_identical_disjoint_rows_and_reports_both_matrices(self) -> None:
        # Ten valid benign rows; the first two are reserved by fraction=0.2.
        # Their exact float32 errors are 0.0625 and 0.25, so linear-interpolated
        # P90=0.23125 and P99.9=0.2498125, excluding header/invalid rows.
        levels = [0.25, "A", 1, 0.5, 0, 0.25, 0.375, 0.5, 0.625, 0, 0, 0, 0.25, 0.5, 1]
        labels = ["Benign", "Label", "Normal", "Normal"] + ["Benign"] * 8 + ["DoS"] * 3
        frame = pd.DataFrame({"A": levels, "B": levels, "Label": labels})
        frame.loc[2, "B"] = "bad"
        external = self.root / "external.csv"
        frame.to_csv(external, index=False)
        output = self.root / "calibrated"
        with patch.object(evaluate_ood, "load_assets", return_value=(
            self.model, self.scaler, ["A", "B"],
        )), redirect_stdout(StringIO()):
            self.assertEqual(evaluate_ood.main([
                "--external-only", "--external-csv", str(external),
                "--external-label", "Label", "--alert-threshold", "0.0625",
                "--critical-threshold", "0.25", "--recalibrate-benign-fraction", "0.2",
                "--output-dir", str(output), "--chunksize", "3",
            ]), 0)
        metrics = pd.read_csv(output / "metrics.csv").set_index("dataset")
        zero = metrics.loc["external:external.csv"]
        local = metrics.loc["external_recalibrated:external.csv"]
        self.assertEqual((zero["mode"], local["mode"]), ("zero_shot", "local_recalibrated"))
        for row in (zero, local):
            self.assertEqual((row.source_rows, row.sampled_rows, row.invalid_rows), (15, 15, 2))
            self.assertEqual((row.calibration_rows, row.evaluated_rows), (2, 11))
            self.assertEqual((row.benign_rows, row.attack_rows), (8, 3))
            self.assertEqual((row.critical_tn, row.critical_fp, row.critical_fn, row.critical_tp),
                             (6, 2, 1, 2))
            self.assertAlmostEqual(row.critical_precision, 1 / 2)
            self.assertAlmostEqual(row.critical_recall, 2 / 3)
            self.assertAlmostEqual(row.critical_f1, 4 / 7)
            self.assertAlmostEqual(row.critical_accuracy, 8 / 11)
            self.assertAlmostEqual(row.critical_false_positive_rate, 2 / 8)
        self.assertEqual((zero.tn, zero.fp, zero.fn, zero.tp), (5, 3, 1, 2))
        self.assertEqual((local.tn, local.fp, local.fn, local.tp), (6, 2, 1, 2))
        for row, precision, f1, accuracy, fpr in (
            (zero, 2 / 5, 1 / 2, 7 / 11, 3 / 8),
            (local, 1 / 2, 4 / 7, 8 / 11, 2 / 8),
        ):
            self.assertAlmostEqual(row.precision, precision)
            self.assertAlmostEqual(row.recall, 2 / 3)
            self.assertAlmostEqual(row.f1, f1)
            self.assertAlmostEqual(row.accuracy, accuracy)
            self.assertAlmostEqual(row.false_positive_rate, fpr)
        self.assertAlmostEqual(local.threshold_mse, 0.23125)
        self.assertAlmostEqual(local.critical_threshold_mse, 0.2498125)
        self.assertEqual(zero.threshold_mse, 0.0625)
        self.assertEqual(zero.critical_threshold_mse, 0.25)
        for filename, expected in (
            ("confusion_matrices.csv", [6, 2, 1, 2]),
            ("critical_confusion_matrices.csv", [6, 2, 1, 2]),
        ):
            matrices = pd.read_csv(output / filename)
            self.assertEqual(matrices[matrices.dataset == local.name]["count"].tolist(), expected)
            self.assertEqual(len(matrices), 12)
        metadata = json.loads((output / "evaluation.json").read_text())
        self.assertEqual(metadata["recalibrate_benign_fraction"], 0.2)
        self.assertEqual(metadata["local_calibration"][0]["calibration_rows"], 2)
        np.testing.assert_array_equal(self.scaler.data_min_, [0, 0])
        np.testing.assert_array_equal(self.scaler.data_max_, [1, 1])

    def test_dual_threshold_defaults_and_legacy_arguments(self) -> None:
        args = evaluate_ood.build_parser().parse_args([])
        self.assertEqual(args.alert_threshold, 4.122895188629627e-05)
        self.assertEqual(args.critical_threshold, 0.0014348300639540836)
        self.assertEqual(args.recalibrate_benign_fraction, 0)
        for options in (["--dual-threshold"], ["--recalibrate-benign-fraction", "0.2"]):
            with self.subTest(options=options):
                external = self.root / "defaults.csv"
                pd.DataFrame({"A": [0, 0, 1], "B": [0, 0, 1], "label": [0, 0, 1]}).to_csv(
                    external, index=False,
                )
                with patch.object(evaluate_ood, "load_assets", return_value=(
                    self.model, self.scaler, ["A", "B"],
                )), patch.object(evaluate_ood, "save_results") as save, redirect_stdout(StringIO()):
                    evaluate_ood.main(["--external-only", "--external-csv", str(external), *options])
                effective = save.call_args.kwargs["args"]
                self.assertEqual(effective.threshold, evaluate_ood.ALERT_THRESHOLD)
                self.assertEqual(effective.critical_threshold, evaluate_ood.CRITICAL_THRESHOLD)

    def test_recalibration_requires_valid_benign_and_remaining_evaluation_rows(self) -> None:
        for levels, labels, message in (
            ([1], ["DoS"], "No valid benign"),
            (["A", 1], ["Label", "Benign"], "No valid evaluated rows remain"),
        ):
            with self.subTest(labels=labels):
                path = self.root / "insufficient.csv"
                pd.DataFrame({"A": levels, "B": levels, "label": labels}).to_csv(path, index=False)
                with self.assertRaisesRegex(ValueError, message):
                    evaluate_ood.evaluate_recalibrated_file(
                        path, model=self.model, scaler=self.scaler, expected=["A", "B"],
                        threshold=0.0625, critical_threshold=0.25, recalibrate_benign_fraction=1,
                        chunksize=1, batch_size=2, sample_fraction=1, seed=42,
                    )

    def test_recalibration_fraction_rejects_out_of_range_and_nonfinite_values(self) -> None:
        for value in ("nan", "inf", "-0.1", "1.1"):
            with self.subTest(value=value), redirect_stdout(StringIO()), patch("sys.stderr", StringIO()):
                with self.assertRaises(SystemExit):
                    evaluate_ood.build_parser().parse_args(["--recalibrate-benign-fraction", value])

    def test_recalibration_is_independent_of_chunk_size_with_seeded_sampling(self) -> None:
        path = self.root / "sampled.csv"
        levels = np.linspace(0, 1, 200)
        pd.DataFrame({"A": levels, "B": levels, "label": [0, 1] * 100}).to_csv(path, index=False)
        results = [
            evaluate_ood.evaluate_recalibrated_file(
                path, model=self.model, scaler=self.scaler, expected=["A", "B"],
                threshold=0.0625, critical_threshold=0.25, recalibrate_benign_fraction=0.2,
                chunksize=size, batch_size=32, sample_fraction=0.5, seed=42,
            )
            for size in (7, 50)
        ]
        for first, second in zip(*results):
            self.assertEqual(first.as_metrics(0.0625, 0.25), second.as_metrics(0.0625, 0.25))


if __name__ == "__main__":
    unittest.main()
