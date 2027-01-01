# A walk that calls itself needs a limit on its depth, not only on its steps

- **Area:** `emit/follow.rs` (bodies of functions)
- **What was wrong:** the function that follows a call called itself for each write, each event, and each way that a
  condition opens. One kind of condition was in no limit but the number of steps: those that only unused bits of an
  argument decide, because calls that the ABI wants have one way there. A loop over such bits, `while (word >> 8 > i) i++`
  with a `uint8`, went more than a thousand levels deep. Threads have 2 MiB of stack. Running out of it is no panic that
  something could catch: the whole process ends.
- **How it was found:** by chance. A test for equal code replaced each `PUSH0` by `RETURNDATASIZE`, which made the
  parameter types of a contract wrong, and wrong types lead to such loops. No test with damaged code had shown it, because
  those give the signature that the author wrote.
- **What works:**
  - Writes and events need no second level. They are put in front of the end when it is known.
  - The loop over the instructions returns at a condition, and only then the function calls itself. So the words that
    instructions work with are not on the stack while the rest is followed. In a build without optimizations, one level
    took 44 KB before.
  - Every way that is left behind takes one from a limit.
- **How to apply:** for each recursion, name the number that ends it. If it is a number of steps, multiply it by the size of
  a frame. Test it on a thread with a small stack (`std::thread::Builder::stack_size`), with the deepest program that the
  limits allow, in a build without optimizations.
