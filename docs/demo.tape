# Re-record: vhs docs/demo.tape   (runs the real commands; nothing is staged)
Output docs/demo.gif
Set Shell zsh
Set FontSize 15
Set Width 1280
Set Height 560
Set Padding 18
Set TypingSpeed 18ms
Hide
Type "cd ~/Projects/cms-hipaa-hook-guard; alias python3=/Library/Frameworks/Python.framework/Versions/3.14/bin/python3; rm -f /tmp/hg-demo.jsonl /tmp/hg-demo.key /tmp/hg-demo.pub.b64; PROMPT='$ '; clear"
Enter
Show
Type "python3 guard.py --receipt-log /tmp/hg-demo.jsonl --key /tmp/hg-demo.key --auto-keygen < examples/payloads/deny_phi_exfil.json; echo exit=$?"
Enter
Sleep 2.5s
Type "python3 guard.py --receipt-log /tmp/hg-demo.jsonl --key /tmp/hg-demo.key < examples/payloads/allow_schema_check.json; echo exit=$?"
Enter
Sleep 2s
Type "python3 receipt.py verify /tmp/hg-demo.jsonl --pubkey /tmp/hg-demo.pub.b64"
Enter
Sleep 3s
