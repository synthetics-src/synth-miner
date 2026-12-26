# Invited Kallima miner

On Ubuntu 24.04 x86-64, verify the archive digest through your pool operator's authenticated channel. Extract the archive. From the extracted directory run `python3 -IB install.py` as your ordinary account. The installer places the launcher in your account’s local bin directory. Add that directory to your shell’s search path if necessary. The client uses one CPU thread and requires the OpenSSH client tools.

1. Run `kallima-miner setup`. Enter your Kallima Ironwood receiving address. Send the resulting `request.json` privately to the operator. Keep the work key on this machine.
2. Save the operator's challenge packet locally. Run `kallima-miner attest PACKET OUTPUT`. Use the packet path for `PACKET` and a new filename in the miner’s private data directory for `OUTPUT`. Return that work proof privately. Complete the separate receipt-key and receiver challenge on the receiving wallet.
3. Run `kallima-miner activate`. Enter the current version 2 invitation path and its independently confirmed digest at the prompts.
4. Run `kallima-miner start`. In a second terminal, use `kallima-miner status` to see observed hash counts. Stop with Ctrl+C. Keep the miner's data directory to resume the same work after reconnecting.

A recorded proof awaits chain confirmation. An included award matures after 100 confirmations. Check the confirmed credit in your wallet. If access expires or the operator revokes it, contact the operator privately. Keep your invitation and keys private. The native software notices are included in `app/notices/`.
