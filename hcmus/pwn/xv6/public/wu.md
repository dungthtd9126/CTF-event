# HCMUS CTF 2026 - xv6
A xv6 kernel with some patches by the author:
```c
diff --git a/kernel/kalloc.c b/kernel/kalloc.c
index 0699e7e..c0052c9 100644
--- a/kernel/kalloc.c
+++ b/kernel/kalloc.c
@@ -27,7 +27,7 @@ void
 kinit()
 {
   initlock(&kmem.lock, "kmem");
-  freerange(end, (void*)PHYSTOP);
+  freerange(end, (void*)FLAG_PHYS);
 }
 
 void
diff --git a/kernel/memlayout.h b/kernel/memlayout.h
index 9bc9424..cded79b 100644
--- a/kernel/memlayout.h
+++ b/kernel/memlayout.h
@@ -39,6 +39,8 @@
 #define KERNBASE 0x80000000L
 #define PHYSTOP (KERNBASE + 128*1024*1024)
 
+#define FLAG_PHYS (PHYSTOP - PGSIZE)
+
 // map the trampoline page to the highest address,
 // in both user and kernel space.
 #define TRAMPOLINE (MAXVA - PGSIZE)
```
The challenge first allows users to input the size of the file they wan t. The main bug is not at the xv6 itself, it is the option of the `QEMU` when the host execute it:
```c
-nographic
```
With this mode on, `guest serial console` and `QEMU monitor` is likely using the same `stdio`. The result is the player can use a keyboard shortcut to switch between them:
```c
Ctrl-A c
```
With `QEMU monitor`, the player can inspect the `guest kernel`, allowing players to have arbitrary read.

Back to the diff provided, the flag may be hide at `FLAG_PHYS = KERNBASE + 7fff000 = 0x87fff000`

Before that, we need to input the size of file we want to upload. Because we mainly abuse the mode switch between `qemu monitor` and `qemu guest` so I can just enter `b'\0\n'`, skipping file data input. Then `Ctrl-A c` to switch to `qemu monitor`

After switching, I can use `x/10xg 0x87fff000` to output the data stored inside those addresses in kernel guest

![alt text](./assets/image.png)

The flag is from `0x000000087fff000` to `0x000000087fff018`, I just need to decode it to get flag