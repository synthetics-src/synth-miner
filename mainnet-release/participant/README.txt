SYNTH Mainnet invited miner for Linux x86-64. Extract this verified kit in a private directory.
Run python3 -IB client.py setup using your Ironwood destination. Exchange the work request,
challenge and invitation on the private enrollment channel. Obtain the SHA-256 of the exact
challenge file separately from the operator over a trusted channel. Run client.py attest
PACKET OUTPUT and enter that digest when prompted. Give the resulting proof to the operator.
Use client.py activate with the independently verified invitation digest, then client.py start.
Keep the work key on the miner. Ctrl+C stops mining.
