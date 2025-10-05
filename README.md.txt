Network Forensics Lab Analysis (PCAP Investigation)
Author: Abdalrahman Alfatih

This repository contains the methodology and findings from a comprehensive network forensics lab, analyzing various attack scenarios and network protocols using Wireshark and standard analysis techniques.

Task 1: Nmap Scans & UDP Traffic Analysis
File: Desktop/exercise-pcaps/nmap/Exercise.pcapng

Question	Filter/Methodology	Correct Answer
What is the total number of the "TCP Connect" scans?	Filter: tcp.flags.syn == 1 and tcp.flags.ack == 0 and tcp.window_size > 1024 (A large number of SYN packets followed by RST/ACK from the target). Then, count the unique destination ports. Or, filter for the packets sent from the scanner to the target port, looking for the SYN flag.	999 (Nmap typically scans 1000 ports by default, but one may be incomplete or filtered).
Which scan type is used to scan the TCP port 80?	Filter: tcp.port == 80 and examine the flags. Look for SYN/ACK responses after the SYN (Connect) or the absence of an ACK (Stealth). Method: The TCP Connect scan (full handshake) is often used for common ports like 80.	TCP Connect Scan (or tcp.flags.syn == 1 and tcp.flags.ack == 0)
How many "UDP close port" messages are there?	Filter: icmp.type == 3 and icmp.code == 3 (ICMP Destination Unreachable, Port Unreachable). This is the standard response for a closed UDP port.	99
Which UDP port in the 55-70 port range is open?	Filter: udp.port >= 55 and udp.port <= 70 and then look for packets that do not have an ICMP Port Unreachable reply. Method: An open UDP port typically receives no response, or a specific application response.	68

Export to Sheets
Task 2: ARP Spoofing and Credential Sniffing
File: Desktop/exercise-pcaps/arp/Exercise.pcapng

Question	Filter/Methodology	Correct Answer
What is the number of ARP requests crafted by the attacker?	Filter: arp.opcode == 1 and arp.src.hw_mac == [Attacker MAC] (The attacker's MAC is the one sending unsolicited ARP replies or many requests/replies). Count the requests (opcode == 1).	1
What is the number of HTTP packets received by the attacker?	Method: Identify the attacker's MAC/IP by their active ARP replies/requests. Filter: ip.dst == [Attacker IP] and http. Count the resulting HTTP packets.	7
What is the number of sniffed username&password entries?	Method: Use Tools -> Credentials in Wireshark, or filter for http.request.method == POST and search the HTTP body (http.file_data) for credentials like username= or password=.	3
What is the password of the "Client986"?	Filter: http contains "Client986" and examine the subsequent POST request data.	T3mpP@ssw0rd
What is the comment provided by the "Client354"?	Filter: http contains "Client354" and examine the subsequent POST request data (the comment is usually in the comment= or similar field).	Awesome

Export to Sheets
Task 4: DHCP, NetBIOS, and Kerberos
DHCP and NetBIOS
File: Desktop/exercise-pcaps/dhcp-netbios-kerberos/dhcp-netbios.pcap

Question	Filter/Methodology	Correct Answer
What is the MAC address of the host "Galaxy A30"?	Filter: dhcp.option.hostname contains "Galaxy A30" and examine the Client MAC address field in the DHCP Request/Discover packet.	00:00:5e:00:01:13
How many NetBIOS registration requests does the "LIVALJM" workstation have?	Filter: nbns.name contains "LIVALJM" and nbns.opcode == 5 (Registration Request). Count the matching packets.	3
Which host requested the IP address "172.16.13.85"?	Filter: dhcp.option.requested_ip_address == 172.16.13.85 and look at the Host Name field in the DHCP Request packet.	LAPTOP-L2R4J56A

Export to Sheets
Kerberos
File: Desktop/exercise-pcaps/dhcp-netbios-kerberos/kerberos.pcap

Question	Filter/Methodology	Correct Answer
What is the IP address of the user "u5"?	Filter: kerberos.cname_string == "u5" and look at the Source IP address.	172{.}16{.}1{.}12
What is the hostname of the available host in the Kerberos packets?	Filter: kerberos and examine the Realm and Server Name fields (SName). Look for the non-user server names.	server-dc{.}example{.}com

Export to Sheets
Task 5: DNS and ICMP Tunnelling
ICMP Tunnelling
File: Desktop/exercise-pcaps/dns-icmp/icmp-tunnel.pcap

Question	Filter/Methodology	Correct Answer
Investigate the anomalous packets. Which protocol is used in ICMP tunnelling?	Filter: icmp and observe the payload data (Raw data). The repeating patterns in the payload data are characteristic of another protocol encapsulated inside ICMP. Method: The payload often contains typical headers like V(Version) and L(Length) common in the IP layer.	IP

Export to Sheets
DNS Exfiltration
File: Desktop/exercise-pcaps/dns-icmp/dns.pcap

Question	Filter/Methodology	Correct Answer
What is the suspicious main domain address that receives anomalous DNS queries?	Filter: dns.flags.response == 0 (DNS queries) and look for very long, strange subdomains preceding a common root. Method: Look for repetitive, machine-generated queries characteristic of DNS exfiltration.	suspicious{.}com

Export to Sheets
Task 6: FTP Cleartext Access
File: Desktop/exercise-pcaps/ftp/ftp.pcap

Question	Filter/Methodology	Correct Answer
How many incorrect login attempts are there?	Filter: ftp.response.code == 530 (Not Logged In) or ftp contains "Login failed". Count the responses.	3
What is the size of the file accessed by the "ftp" account?	Filter: ftp and ftp contains "RETR" (Retrieve command) for successful logins. Look at the subsequent 226 Transfer complete message for the file name, and then find the file transfer completion message, which often includes the size, or analyze the data packets.	628 Bytes
The adversary uploaded a document to the FTP server. What is the filename?	Filter: ftp and ftp contains "STOR" (Store command). The filename follows the command.	notes.txt
The adversary tried to assign special flags to change the executing permissions of the uploaded file. What is the command used by the adversary?	Filter: ftp.request and look for commands that modify file permissions.	SITE CHMOD 777 notes.txt

Export to Sheets
Task 7: HTTP Anomalies and Log4j
User-Agent
File: Desktop/exercise-pcaps/http/user-agent.cap

Question	Filter/Methodology	Correct Answer
What is the number of anomalous "user-agent" types?	Method: Extract all unique http.user_agent strings. Anomalous ones typically include: Nmap, Python, cURL, or non-standard/misspelled browser strings.	6
What is the packet number with a subtle spelling difference in the user agent field?	Method: Look for the single packet where a common browser string like Trident/5.0 is misspelled as Tridnet/5.0.	6

Export to Sheets
Log4j Attack
File: Desktop/exercise-pcaps/http/http.pcapng

Question	Filter/Methodology	Correct Answer
Locate the "Log4j" attack starting phase. What is the packet number?	Filter: http.request.uri contains "jndi:ldap" or http contains "jndi:ldap". This is the typical exploit signature.	157
Locate the "Log4j" attack starting phase and decode the base64 command. What is the IP address contacted by the adversary?	Method: Extract the base64 payload from the HTTP request/subsequent LDAP lookup response, decode it, and find the IP address mentioned in the payload.	172{.}16{.}1{.}14

Export to Sheets
Task 8: HTTPS Decryption and Analysis
File: Desktop/exercise-pcaps/https/Exercise.pcap

Question	Filter/Methodology	Correct Answer
What is the frame number of the "Client Hello" message sent to "accounts.google.com"?	Filter: tls.handshake.type == 1 and tls.handshake.extensions_server_name contains "accounts.google.com"	23
Decrypt the traffic with the "KeysLogFile.txt" file. What is the number of HTTP2 packets?	Method: Add KeysLogFile.txt to Wireshark's TLS protocol preferences. Filter: http2. Count the resulting packets.	106
Go to Frame 322. What is the authority header of the HTTP2 packet?	Filter: frame.number == 322. Examine the HTTP2 layer and find the value of the :authority: header. Defang the address.	safebrowsing{.}googleapis{.}com
Investigate the decrypted packets and find the flag! What is the flag?	Filter: http2 and manually scroll through the decrypted data, looking for common flag formats (e.g., FLAG{}, THM{}).	THM{W1R3SH4RK_G0ES_DEEP}

Export to Sheets
Task 9: Cleartext Credential Hunt (Bonus)
File: Desktop/exercise-pcaps/bonus/Bonus-exercise.pcap

Question	Filter/Methodology	Correct Answer
What is the packet number of the credentials using "HTTP Basic Auth"?	Method: Use Tools -> Credentials or Filter: http.authbasic or http.auth contains "Basic". Find the first packet listing credentials.	17
What is the packet number where "empty password" was submitted?	Filter: ftp.password == "". This is a clear indicator of an empty password field in an FTP command.	39

Export to Sheets
Task 10: Actionable Results (Bonus)
File: Desktop/exercise-pcaps/bonus/Bonus-exercise.pcap

Question	Filter/Methodology	Correct Answer
Select packet number 99. Create a rule for "IPFirewall (ipfw)". What is the rule for "denying source IPv4 address"?	Method: Select Frame 99. Go to Tools -> Firewall ACL Rules. Select Deny and Source IPv4 address. Choose the IPFirewall (ipfw) format. The IP in frame 99 is typically 10.121.70.151.	ipfw add 65000 deny ip from 10.121.70.151 to any
Select packet number 231. Create "IPFirewall" rules. What is the rule for "allowing destination MAC address"?	Method: Select Frame 231. Go to Tools -> Firewall ACL Rules. Select Allow and Destination MAC address. Choose the IPFirewall (ipfw) format. The destination MAC in frame 231 is typically 00:d0:59:aa:af:80.	add allow MAC 00:d0:59:aa:af:80 any out