# oxp-verify

Checks whether an `.oxp` file is intact and follows version 0.6 of the [OXP specification](https://github.com/OunceGang/OXP/blob/main/SPEC.md). It is a single file with no dependencies, and it does not modify anything.

## Usage

You need Node 22.15 or later.

```bash
node oxp-verify.mjs game.oxp
node oxp-verify.mjs game.oxp --files   # also lists the files
```

| Exit code | Meaning |
| :--- | :--- |
| 0 | `VALID` |
| 1 | `INVALID`; the reasons are shown |
| 2 | Could not be checked (missing file, old Node version…) |

## What it checks

- Header, tables, bounds and overlaps.
- The hash of every block and every section.
- The combination of programs and the sections in each one.
- References, languages and file order.
- That `main.npdm` matches the copy stored with the signature.

It also shows the package identity, which tells you whether two files contain the same game.

## Common messages

| Message | Likely cause |
| :--- | :--- |
| the header is empty | The dump was interrupted, for example because the card was full |
| should be X bytes and is Y | The copy is incomplete |
| wrong magic | It is not an OXP, or it is an old `.nep` |
| wrong hash in a block | The file is damaged; copy it or dump the game again |
| Warning: no logo | The game has no logo or it could not be read. Not an error |

## What it does not check

- **Nintendo's signature.** It only checks that the two copies of `main.npdm` match.
- **That the game starts.** `VALID` means the file is intact and follows the format.
- **Who made the package.** The hashes detect damage, not forgery.

## Performance

A 7.83 GiB package takes about 18 seconds on a Mac. With a synthetic 5 GiB one, it used about 130 MB of memory.

## Relationship with the specification

If this tool and the specification disagree, the specification prevails. Please report the difference.

Do not attach games, dumps or keys to a report: the output of the tool is enough. Check first that it contains no personal data, such as folder names.

## License

[MIT](LICENSE).
