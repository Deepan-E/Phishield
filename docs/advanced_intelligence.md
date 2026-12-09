# V3 advanced campaign intelligence and detection evaluation

## Graph relationships

Use Threat campaigns → Relationship graph. The original exact domain-pair view remains available. A node is the latest representative of a distinct normalized raw-message fingerprint within the latest 200 qualifying investigations (risk ≥ 30, last 30 days). Duplicates and older/unprofiled records are excluded. A direct edge requires a shared origin domain and a different link hostname, or a shared attachment SHA-256 hash and at least one shared eligible domain. Attachment hashes are recovered from the exact generated static-analysis metadata format in existing findings, so no schema changes or new raw data storage are necessary. Only hashes recorded in V3 are available. A common file or domain may be benign; edges are hypotheses, not proof.

An inverted index maps indicators to node IDs. Pairwise matches form an undirected adjacency list; breadth-first search (BFS) extracts connected components. A and C may be indirectly related through B, without a direct edge. The graph draws up to 12 connected nodes; the table lists all group members, and the expanded evidence shows at most 100 direct relationships. Group identifiers are temporary and may change as the rolling window changes. Risk scores are unchanged. All queries are read-only and parameterized; placeholder lists are generated from bounded record counts.

## Detection evaluation

Detection evaluation → Run evaluation executes the current offline rule engine against the 28 fixed synthetic cases in `evaluation/synthetic_cases.csv` (14 phishing, 14 legitimate). Labels represent the fictional scenario's intent, not the engine output. The fixed threshold is 30: Medium/High means flagged for review. Accuracy = (TP+TN)/N; precision = TP/(TP+FP); recall = TP/(TP+FN); F1 = 2TP/(2TP+FP+FN); false-positive rate = FP/(FP+TN). Undefined metrics show N/A. No database writes, mailbox access or reputation requests are made. The cases include deliberately ambiguous benign and malicious text, static file markers and a reserved-IP QR fixture. The benchmark is author-created, small, balanced and not an independent real-world validation set. Do not claim these metrics as operational accuracy. Keep a separately collected, independently labeled holdout set for future evaluation; never tune rules on the holdout. The evaluator accepts a local CSV with the same columns through Python, e.g. `python -c "from services.evaluation_service import read_cases,evaluate; print(evaluate(read_cases('local_cases.csv'))['metrics'])"`. Use only authorized, sanitized datasets and do not commit them. The web UI uses the bundled synthetic file only.


## Evaluation interface terminology

| Display label | Standard metric |
|---|---|
| Overall Accuracy | Accuracy |
| Alert Accuracy | Precision |
| Threat Detection Rate | Recall |
| Detection Balance | F1-score |
| False Alarm Rate | False-positive rate |

Threat Detected = TP; Threat Missed = FN; False Alarm = FP; Correctly Cleared = TN. Correctly Cleared describes a legitimate-labeled benchmark case not flagged for review, not a safety guarantee.
