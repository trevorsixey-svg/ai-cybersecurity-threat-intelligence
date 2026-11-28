# Detection methodology

## Synthetic data

A seeded generator produces benign flows and five labelled scenario families: brute-force authentication attempts, port scanning, denial-of-service-like volume bursts, periodic command-and-control-like sessions, and large outbound data transfers. These are deliberately constructed patterns for software testing and demonstration. They are not a representative sample of operational network traffic.

## Supervised classification

A Random Forest multiclass classifier is trained on a separate generated dataset. Evaluation uses a stratified held-out test partition. The dashboard reports binary benign-versus-attack ROC-AUC, average precision, precision, recall, F1 and accuracy. The predicted family is retained as an investigative hint.

## Anomaly detection

An Isolation Forest is fitted only to generated benign training flows. Its decision function is transformed into a bounded display score. The anomaly score is not a calibrated probability.

## Explainable rules

Rules are independent of the learned model and produce named reasons. Rule count is normalised to a score. This makes deterministic evidence visible to an analyst rather than hiding it inside a model output.

## Composite risk

The demonstration score is a weighted combination of attack probability, anomaly score and rule score, with an additional IOC-match contribution. The score is used for triage and threshold exploration only. It is not calibrated to operational incident likelihood.

## ATT&CK context

The predicted scenario family is associated with a relevant MITRE ATT&CK technique reference. Mapping is contextual metadata, not evidence of adversary identity, intent or confirmed compromise.
