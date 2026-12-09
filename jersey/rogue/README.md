# Jersey CTF 2026 - rogue
A simple `Use After Free` challenge, the option `1` of the program free `serviceShuttle` heap pointer. That pointer is also contains the pointer used in option `3` at `0x405120`. 
```c
0x4050f0	0x0000000000000000	0x0000000000000051	........Q.......
0x405100	0x0000000000000405	0x63910ffd1aec0966	........f......c	<-- tcachebins[0x50][0/1]
0x405110	0x0000000000464649	0x0000000000000000	IFF.............
0x405120	0x0000000000405150	0x0000000000000000	PQ@.............
0x405130	0x0000000000000000	0x0000000000000000	................
```
The user can reclaim that freed `serviceShuttle` chunk with option 2, which allocates the same size chunk and they can write at max 40 bytes, allowing me to overwite `serviceShuttle + 4)` and point to the location of the flag on the heap, successfully get arbitrary read and win the challenge

**We have already had heap address due to initial output of the program**
```c
========================================
  ROGUE SHUTTLE RESCUE BUS v2.1
========================================
BOOT STATUS: Rescue shuttle drifting.
TECH NOTE: Cryopod telemetry is unstable.
[ SHUTTLE HANDLE: 0x13696100 ]
```
Now I just need to change the address to flag pointer and here we go
![alt text](image.png)
