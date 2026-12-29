# 2026-12-29: a fixed sentence said that all labels were there, and a fifth was missing

- Tried: judge the labels of both whole catalogs in shards, join them by a script, and let the script announce "both catalogs have the strictest labels".
- Scope: 6,611 dev and 6,859 blind contracts, 5,545 and 5,677 of them from a release of solc that checks labels.
- Yield: 1,048 dev contracts and 1,255 blind ones had never been tried, because the shards ended early. They were judged by the ABI, so the table said .977 where a sample had said .995.
- Killed by: a sentence that was written before the run. The numbers beside it showed the gap, and nobody compared them with the number of contracts that can have labels.
- Worth retrying: yes, with counts. The script that joins now counts in the catalog how many contracts can have labels, how many have some, and why the others do not. `compare` prints `BY THE ABI ONLY: mutability of N contracts, with X of the Y wrong labels`.
- Learned on the way: if a sample and the whole differ, find out why before anybody quotes one of them. And a table should name what it judged by a weaker truth, not only what it could not judge at all.
- Evidence: `py/tests/test_compare.py::test_the_table_says_how_many_labels_only_the_abi_judges`
