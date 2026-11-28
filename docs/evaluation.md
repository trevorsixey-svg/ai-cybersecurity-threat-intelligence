# Evaluation plan

The initial benchmark is deterministic and synthetic. The current held-out metrics validate that the code pipeline runs and that the generated patterns are learnable; they do not estimate operational detection performance.

## Recommended extensions

1. Repeat training and evaluation over at least 10 random seeds and report mean, standard deviation and confidence intervals.
2. Evaluate on a public, appropriately licensed intrusion-detection dataset after documenting provenance and preprocessing.
3. Report per-family precision, recall, F1 and confusion matrices, not only binary metrics.
4. Measure false-positive rates under changing benign traffic distributions.
5. Test calibration separately before presenting any output as a probability.
6. Conduct threshold analysis using analyst workload and missed-event trade-offs.
7. Validate IOC correlation using a documented, versioned feed in a controlled environment.
8. Add drift monitoring and temporal holdout evaluation.

Do not present proposed extensions as completed experiments. Synthetic scores must not be compared directly with real-world IDS benchmarks.
