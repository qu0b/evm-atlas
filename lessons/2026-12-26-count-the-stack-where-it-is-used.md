# Count the stack where it is used

- **Area:** `emit/bodies.rs`, skeletons for solc's legacy code generator.
- **Tried:** limits on the number of parameters and results, measured with simple values. One contract still
  failed with "stack too deep": the key of its mapping was read from another mapping.
- **Why:** only reading a parameter reaches far down the stack. What lies above it is the later parameters,
  the results, and what waits for the expression that is written: two words for each mapping whose key is
  computed, one for the right side of a comparison, one for each value of the list before it.
- **Result:** the sum must be at most 16. With solc 0.8.28, 1,800 of 1,800 random bodies at the limit compile
  and 1,800 of 1,800 one word above it do not. No limit on counts can say that.
- **Also:** more than 12 results that are assigned one by one never compile, not even constants.
- **Watch out:** the first version of the rule was right for the table it came from and wrong for one random
  body in three with assigned results, because the table had no comparisons.
