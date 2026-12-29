# The gate and real contracts show different mistakes about types

`type-eval` scores the inferred types of parameters and results on whole catalogs. The gate over generated contracts
judges with the same code. Both have now seen the same engine (`main` at f1cc7da4):

| Wrong parameters | Generated (39 contracts) | Dev (5,362 contracts) |
|---|---|---|
| A `bytes` member of a struct in a list, such as `(address,bytes)[]`, is taken for two unknown words | none | 58 contracts, solc |
| Vyper before 0.3.4: parameters at the end are missing (see the lesson of the next day for the causes) | 17 functions | 81 contracts |
| Vyper: a conversion in the source is taken for the check of the decoder | 94 types, the largest class | at most 9 contracts |
| Vyper: one function makes all lists of the contract one word longer | none | 16 contracts |
| Two of eight contracts of Solar lose every function | 34 functions | not seen in 20 contracts |

- **Neither replaces the other.** Generated contracts have forms that nobody deployed yet, and real ones have habits that no
  generator has. Take the order of repairs from the counts on dev, not from the length of the list in the gate.
- **Count contracts, not functions.** Contracts of one project share their mistakes, and one odd type in a large
  interface gives hundreds of wrong words.
- **A shared property is not the cause.** All 16 contracts in which lists get longer also have a function without parameters
  that reads `msg.data`. Twins with and without such a function gave the same types in seven releases of Vyper. Asking the
  engine about one function at a time then showed which ones change the others: they take a single `address` or `uint256`,
  and read `msg.data` at a fixed place behind it. For the engine that was a parameter that only Vyper 0.4 can have, so it
  counted the words of all functions by the rule of 0.4. Twins with this form go wrong from 0.3.7 to 0.3.10, as predicted.
- **Try the smallest form before you look at an odd contract.** Every `bytes` member of a struct in a calldata list was missed,
  in 42 of 42 builds with seven uses. The score called it a rare mistake, because few contracts take such lists.
- **Give the gate the forms that it lacked, and let the sources say when it has them.** After the first change of the generator,
  one of five new contracts read a member of a list element, and none did so in calldata. A form that has to be there needs
  a function of its own in each contract. In the six new contracts (45 in all), `main` is wrong about each of the five lists
  of such structs in calldata, knows nothing about the four in memory, and sees a word too many in each of the 12 functions
  of Vyper that take a text.
- **A judge has to take "not known" as the reader does.** The engine says `?` alone if it knows nothing about a list, and the
  emitter prints no parameters then. The judge took it for one word, so it was a wrong number of them: 41 of the 233 wrong
  lists that a later engine had on 6,819 contracts of dev, and 18 of the 43 of Vyper 0.2. Look at what a score calls wrong
  before you explain it.
- **An improvement can uncover an older mistake.** The gate has one line for a list with a wrong number of words. A repair made
  three of these lists as long as they should be, and the wrong `uint8` that each had all along looked like a new error. What
  the old list said about a place is known now.
