# A second try keeps what the first one found

**Tried:** contracts are explored twice if telling their functions apart uses up the budget: the second
time with joined functions, from the start. Everything that the first run had found was thrown away.

**Result:** the second run gets further, but it knows less. Six functions that write to slots of their own
in shared code are one state after three visits, and three slots were lost. On 210 builds of 24 to 64 KB,
keeping the first run's findings adds 3 events, all in the ABIs, and shows 4 variables as written that
looked read-only. Nothing is lost. On 7,792 smaller mainnet contracts no report changes.

**Watch out:**
- Findings may be kept because each comes from a path that can run. "Every path" facts may not: they need
  a complete run.
- The set that keeps duplicates out has to come along with the list it belongs to. With the set alone, the
  second run took the first run's events for reported, and they were gone. No test noticed until one
  had an event that only the first run can name.
- A cell that is filled once belongs to something that exists once. The search for ERC-7201 places was
  kept per function, and 200 functions with one hash each took 1.4 s at 64 KB instead of 0.05 s.
- A program that should be slow and is not may miss the case. Small numbers count as slots without that
  search, so the first programs showed nothing.
