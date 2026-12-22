# Re-record from the repo root, with the virtual environment active: vhs docs/demo.tape
# (runs the real commands; nothing is staged)
Output docs/demo.gif
Set Shell zsh
Set FontSize 15
Set Width 1280
Set Height 560
Set Padding 18
Set TypingSpeed 18ms
Hide
Type "D=$(mktemp -d /tmp/hook-guard.XXXX); PROMPT='$ '; clear"
Enter
Show
Type "python3 guard.py --receipt-log $D/log.jsonl --key $D/key --auto-keygen < examples/payloads/deny_phi_exfil.json; echo exit=$?"
Enter
Sleep 2.5s
Type "python3 guard.py --receipt-log $D/log.jsonl --key $D/key < examples/payloads/allow_schema_check.json; echo exit=$?"
Enter
Sleep 2s
Type "python3 receipt.py verify $D/log.jsonl --pubkey $D/key.pub.b64"
Enter
Sleep 3s
Hide
Type "rm -r $D"
Enter
Sleep 500ms
