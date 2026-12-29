// SPDX-License-Identifier: MIT
// For solc 0.1.6 to 0.4.11. The first of them do not know `pragma`.

/// Before 0.4.7 the decoder leaves the unused bits of an argument, and code clears them only where they matter.
contract OldProbe {
    /// The getter stores its key as it is.
    mapping(address => uint256) public balanceOf;
    mapping(bytes32 => uint256) private notes;
    uint64 private counter;
    bytes4 private last;
    uint256 private total;

    event Reported(bytes15 indexed reason);

    function count(uint64 n) {
        counter += n;
    }

    function next(uint8 n) returns (uint8) {
        return n + 1;
    }

    function isLast(bytes4 id) returns (bool) {
        return id == last;
    }

    function report(bytes15 reason) {
        Reported(reason);
    }

    /// Cleaned for the comparison, and not for the sum.
    function step(uint8 n) {
        if (n > 3) total = 1;
        counter += n;
    }

    /// A number that is compared uses all bits if nothing has cleaned it.
    function pay(address to, uint256 amount) {
        if (balanceOf[msg.sender] < amount) throw;
        balanceOf[to] += amount;
    }

    /// The same for a sum. A narrower number would have been cleaned before.
    function add(uint256 n) {
        total += n;
    }

    function keep(uint256 value) {
        total = value;
    }
}
