# UDP admission comparison

The candidate separates existing SIP state from new traffic using bounded
reserves. Reject the hypothesis if either real-process test fails or the
score does not improve. Both checks are fixed at 482fdcf. The proxy fixture
SHA-256 was d68d8e0d15bbdd1be3aa5e7460c17da17d4018d72989c468b958386478c7a729.

The baseline lacked admission reporting and the continuation test timed
out. The candidate passed both checks, responding to 201 of 500 health
probes, then returning 200 after recovery. Another source remained responsive.
The existing call received 180, CANCEL, 487 and ACK processing, with four
correlated packets counted. The absolute number of UDP replies is not a
throughput benchmark. The two successful process launches used separate
Docker target volumes and the same read-only gate inputs.

An intermediate launch reused the baseline executable through a shared
build target. The binary lacked the candidate counter string and the
dependency files lacked admission.rs. That launch was invalid. The isolated
rebuild evaluated the same source with no changes. No further candidates.
