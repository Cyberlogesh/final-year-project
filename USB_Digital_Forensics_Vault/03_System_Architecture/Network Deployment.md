# Network Deployment: Ethernet and Wi-Fi

The forensic software must behave identically over wired and wireless LAN. The network medium changes; the application protocol does not.

## Wired Ethernet
- Connect the server and clients to the same router or network switch; alternatively use a direct Ethernet cable between two compatible computers.
- Confirm that all machines have addresses in a mutually reachable subnet.
- Configure the server to listen on its LAN interface.
- Permit the chosen TCP port through Windows Firewall only on the trusted Private network profile.

## Wireless Wi-Fi
- Connect all laptops to the same Wi-Fi router or mobile hotspot.
- Find the server laptop's active Wi-Fi IPv4 address using `ipconfig`.
- Configure each client with the server's current address.
- Some hotspots enable client/AP isolation. If clients cannot reach the server, use a normal router or wired LAN.

## Client configuration example
`SERVER_URL = "https://<server-ip>:<port>"`

Use the actual server address and configured port; do not copy an example IP blindly.

## Connectivity checks
1. Confirm all machines are on the same intended network.
2. Check the server's active IPv4 address.
3. Test reachability with `ping` where permitted.
4. Test the API endpoint from a client.
5. Verify firewall rules and hotspot client isolation.
6. Confirm authenticated event submission in the dashboard.

## Demonstration matrix
| Test | Network | Expected result |
|---|---|---|
| Two-machine test | Ethernet | Client submits an event to server |
| Three-machine test | Wi-Fi hotspot/router | Both clients appear in dashboard |
| Network interruption | Either | Client queues and retries events |
| Server address changes | Either | Client configuration is updated safely |
