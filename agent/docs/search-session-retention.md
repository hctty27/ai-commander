# Search retention and admission under sustained use

Desktop Commander Remote's published local search manager retains completed sessions for a five-minute readback window, including recently completed or stopped results; it does not cap the number of retained sessions in the same way. AI Commander's prior release also retained them, while imposing a 32-total-session cap to bound resources. Thus 32 sequential successful complete/stop pairs could reject the next search for the remainder of the retention window. This was observed in the same-machine baseline run 51515832394, which failed at the 33rd search.

The bounded alternative preserves the 32-table limit: when admitting a new search and no free entry exists, it evicts the least-recently-read **completed** result, allowing sustained sequential searches on one device. A search with cancellation requested but whose worker has not published the final outcome still counts as running. Neither it nor any running worker can be displaced. If all 32 entries are active, admission retains the existing explicit capacity refusal. Existing five-minute retention is unchanged when there is no pressure; recently paged results get priority when the table is full. Pagination on expired/evicted IDs now explicitly explains that the caller must launch a new search. No result cache grows beyond the existing bound, no new tool name or broader file permission is introduced, and no per-session size, time, or authorization guard is relaxed.

Regression coverage:

* 128 actual asynchronous filename searches in one long-lived instance, each verified complete and explicitly stopped, retaining at most 32.
* Touching an older complete result keeps it available; the least-recently-read completed result expires on the next admission.
* A table of 32 active/cancellation-pending workers rejects overflow; only after confirmed worker completion may a replacement be admitted, leaving the remaining active sessions untouched.
* Recent results and disconnect cleanup remain accessible/functional.

The benchmark latency workload is unchanged between the revised baseline and the candidate, with the sustained admission probe reported separately. See [performance benchmark methodology](performance-benchmark.md). The original hosted vendor relay is not part of these local comparisons.
