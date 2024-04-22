# Roadmap

## Works now

- Create a key file, store a file, open it again
- Changed, swapped and forged files are refused

## Next

| Step | Why it comes next | How I will know it worked |
|---|---|---|
| Encrypt in the browser with the Web Crypto API | The server would never see a key, which removes the largest limitation | A recorded upload contains neither the passphrase nor readable content |
| A signed list of all files | Deleted files are not noticed today | The attack script gets an eighth attack, deleting a file, and it is reported |
| Sharing with another person | The design allows it: wrap the same AES key a second time | The second person opens the file with their own key file, and a third cannot |
| Delete a file, and change keys | Both are part of handling keys properly | After a change of keys, the old key file opens nothing |
| Encryption in pieces | Removes the limit of 50 MB | A 1 GB file is stored with less than 200 MB of memory |

## Open questions

- How does a user check that a public key belongs to the right person, once files are shared?
- Is a passphrase with a key file bearable for daily use, or do people start leaving both on the desktop?

## Not planned

- Accounts with a password reset. Whoever can reset access can also read the files
- Encryption algorithms of my own
