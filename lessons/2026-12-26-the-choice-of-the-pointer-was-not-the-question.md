# Which operand is the pointer was not the question

**Area:** `ir/ssa/free_pointer.rs` (free memory pointer), 2026-12-26

- **What was tried:** in `a + b` often nothing tells which operand is the pointer. The proof takes the first operand of
  every such sum, and if that fails the last one of every sum. A search that decides for each sum on its own is
  complete: collect all ways to show each claim, then take back claims without a way until nothing changes.
- **What it gave:** nothing. In 9,660 functions of two dev sets no share of known data rose by more than one read, and
  a few reads were lost. A caller already knows a result as an expression of its arguments, so chains of
  functions that swap the operands work with the simple rule, too. It was not merged.
- **Why it looked promising:** `arg + arg` and `ret + ret` were high on the list of claims that fail first. That a sum
  fails does not say that the choice was wrong. Print for each operand whether it may be a pointer and whether it is
  small *before* writing the rule.
- **A trap on the way:** a constant in the heap plus a rounded length is a pointer as well. Leaving out operands that are
  not computed from a load loses the pointer after the first allocation.
- **What reading the same code did give:** each claim about a parameter went over what all edges of the function set.
  Two blocks that lead to each other on 200 ways with 200 numbers on the stack (about 2 KB) took 1.9 s of CPU. With
  one table per function it is 0.4 s. A limit on the number of questions does not limit the cost of one question.
- **How to measure on a busy machine:** CPU time or instructions. Wall times of one and the same binary were 2x apart
  here, and looked like the gain of a build that had in fact failed.
