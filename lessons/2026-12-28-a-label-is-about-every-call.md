# A label is about every call with the selector

`view` was decided by what happens between the start of a call and the function. A trap in front of the dispatcher that
writes and stops never gets to the function, so the label did not mention it. Two tests even demanded that.

- **Ask what a reader does with the claim.** `view` means that a `STATICCALL` does not fail because of a write. That is a
  statement about calls, not about the code behind one address.
- **Look again only where a path says so.** The first repair followed every function of a contract once more from the
  start. With one comparison after the other, 280 functions used up the budget, and honest functions became `payable`. The
  walk knows for each path which selectors are left, and for a fallback there are none.
- **Where paths meet, knowledge gets lost.** The walk drops what it assumed when it comes to a known state a second time.
  What the later paths knew has to be written down there, or a trap that short calls reach first hides the others.
- **A path that has refused a value cannot take one later,** however little is known about its end.
