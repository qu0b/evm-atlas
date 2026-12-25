// SPDX-License-Identifier: MIT
// Repo-owned source for the `const_prop` compiler matrix: legacy solc tests the result of the call in a
// `try` twice, and the stack is higher where it succeeded (solc >= 0.6.0).
pragma solidity >=0.6.0;

interface ITarget {
    function peek() external returns (uint256);
    function look() external view returns (uint256);
}

contract TryProbe {
    event Got(uint256 value);
    event Failed(uint256 count);
    event Refused(bytes data);

    uint256 private last;
    uint256 private failures;

    function attempt(ITarget t) external returns (bool) {
        try t.peek() returns (uint256 got) {
            last = got;
            emit Got(got);
            return true;
        } catch {
            failures += 1;
            emit Failed(failures);
        }
        return false;
    }

    function explain(ITarget t) external returns (uint256 n) {
        try t.peek() returns (uint256 got) {
            n = got;
        } catch Error(string memory reason) {
            n = bytes(reason).length;
        } catch (bytes memory data) {
            emit Refused(data);
        }
        last = n;
    }

    // Reads only, on both ways out of the call.
    function probe(ITarget t) external view returns (uint256) {
        try t.look() returns (uint256 v) {
            return v;
        } catch {
            return failures;
        }
    }
}
