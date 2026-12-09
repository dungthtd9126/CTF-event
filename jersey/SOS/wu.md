# Jersey CTF 2026 - SOS
This challenge is simple, they give us a `sos_message.txt` and `astro_beacon` binary. The binary is worked as a decoder for `sos_message.txt` file so I just copy paste the message from given file to the binary for it to decode.

![alt text](./assets/image.png)

The next thing is checking the message inside `decode_result.txt` just created:

```txt
oxygen check says everyth0110101001100011011101000110011001111011011011000110111101110011011101000101ing is fine please ignore1111011010010110111001011111011100110111000001100001011000110110010101111101 this suuuuuper boring space report
```
From here we got 2 lines of binary data:
```
0110101001100011011101000110011001111011011011000110111101110011011101000101

1111011010010110111001011111011100110111000001100001011000110110010101111101
```
These 2 lines are 0x98 bytes in length so I will just paste it to tools or AIs for it to fast decode for me

- So we got the final flag:
```c
jctf{lost_in_space}
```