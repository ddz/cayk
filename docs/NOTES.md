Remote YubiKeys:
* Use pre-established security domain or SCP11b
  * Can initialize over default SCP11b or SCP03 keys (warns that is not
    safe)
* PIV 9C is CA private key
* PIV 9D is used to decrypt encrypted state 

Remote PCSC socket (PCSCLITE_CSOCK_NAME)
* https://blog.apdu.fr/posts/2022/02/one-smart-card-reader-accessible-from/
* https://blog.apdu.fr/posts/2010/11/pcsc-client-and-server-on-two-different/

ssh -N -L /tmp/pcscd.comm:/run/pcscd/pcscd.comm user@reader-host

* Write utility in Go for portability that uses remote pcscd socket
