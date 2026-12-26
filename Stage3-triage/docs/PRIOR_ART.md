# Prior art and research hypothesis

| Work | Relevant method and implication |
| --- | --- |
| AFL/AFL++ | Coverage tuples and corpus minimization reduce repeated observations. Coverage distinguishes exercised behavior and can merge shared detector paths or split a single cause that manifests along several paths. AFL++ also documents CASR integration for richer crash reports. [AFL technical details](https://github.com/google/AFL/blob/master/docs/technical_details.txt) · [AFL++ docs](https://github.com/AFLplusplus/AFLplusplus/blob/stable/docs/fuzzing_in_depth.md) |
| CASR | Crash reports, filtered stack evidence, deduplication, and clustering provide a practical comparison. Stack visibility and unwind quality limit this signal in stripped binaries or non-crashing anomalies. The stack baseline is an exact ordered fingerprint, and CASR itself was not executed. [CASR usage](https://github.com/ispras/casr/blob/master/docs/usage.md) |
| Igor | Uses root-cause clustering based on execution behavior to improve on crash-location and stack signatures. Its study illustrates the importance of trustworthy root-cause labels and the cost of obtaining richer traces. Our study asks when additional producer evidence is worth acquiring and when it leaves a decision unresolved. [Igor, CCS 2021](https://hexhive.epfl.ch/publications/files/21CCS.pdf) |
| Delta debugging | Reduction uses a testing predicate to preserve a failure during simplification. A weak predicate can accept a different failure. [Zeller and Hildebrandt, TSE 2002](https://www.st.cs.uni-saarland.de/papers/tse2002/) |
| Magma | Instrumented ground truth distinguishes events reaching bugs from events triggering them. [Magma paper](https://arxiv.org/abs/2009.01120) |
| Active constraints and abstention | Active clustering selects informative pairwise constraints under query cost. Selective classification makes coverage and error trade-offs explicit. These precedents establish that adaptive queries and abstention are known ideas. [Basu et al.](https://epubs.siam.org/doi/10.1137/1.9781611972740.31) · [Xiong et al.](https://arxiv.org/abs/1402.1783) · [Geifman and El-Yaniv](https://papers.neurips.cc/paper_files/paper/2017/hash/4a8423d5e91fda00bb7e46540e2b0cf1-Abstract.html) |

## Candidate contribution

Test whether a reproducibility-conditioned acquisition policy can conserve evidence-window budget while reducing false merges on stripped-binary and non-crash observations. The policy uses candidate-set ambiguity to select evidence, then treats incomplete or conflicting provenance as a reason to abstain. The defensible claim is about the policy's measured accuracy–cost frontier on independent observations.

- **H1** · Compared with a multi-evidence baseline under the same replay budget, qualified additional summaries reduce false-positive pairs at similar coverage.
- **H2** · A selective policy matches unconditional acquisition on a pre-specified pairwise F1 tolerance with fewer requests or lower measured diagnostic cost.
- **H3** · Injecting mapping drift, missing stacks, and short windows increases abstentions while avoiding a proportional increase in false merges.

A hold-out with varied signal and environment distributions, actual diagnostic CPU costs, and a comparison to stronger active-clustering policies is necessary before a novelty or generalization claim. Open questions include prior uncertainty-driven trace sampling in crash triage, comparing against fuzzy stack clustering, and how to calibrate the diagnostic costs of heterogeneous evidence backends. [Regression coverage](EVALUATION.md)
