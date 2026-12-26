# A limit on steps is not a limit on what they leave behind

**Context:** `ir::ssa::lift` copies a block for each stack height, and stops after 4,000,000 instructions and stack items.
Hostile programs of earlier rounds were written by hand, one per idea, and all of them were fine.

**What went wrong:** a loop with 24 KB of `SLOAD` that leaves seven words on the stack has 148 copies. That is 3.5 million
steps, so the limit held, but each one left an effect and a value: 1.6 GB and 6 s for one function. The program was found
by repeating every short piece of code up to the size of a contract, in a loop, behind a jump, and in straight code.

**What works:** what is made is counted as well, 2^18 values and effects for one external function and all that it calls.
Real functions need 64,198 at most (66,000 functions of mainnet, dev and blind), and 0 of their lifted forms changed.
The program now needs 44 MB and 0.04 s. Long code that runs once is not affected, which has a test of its own.

**Also learned**
- For each limit, ask what one unit of it leaves in memory, and multiply. Here it was 450 bytes times 4,000,000.
- Results were cloned while the drafts they came from were still there. Moving them halves the peak for free.
- Measure what real code needs before choosing the number. The step limit could not be lowered: some real functions use up
  half of it, and hardly make anything.
