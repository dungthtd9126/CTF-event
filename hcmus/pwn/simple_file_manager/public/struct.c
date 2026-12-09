
struct dir {
    char name[0x10];
    struct file *files[16];
}; // 0x90 bytes

struct file {
    uint32_t mode;       // +0x00
    uint32_t checksum;   // +0x04
    uint64_t size;       // +0x08
    struct ext *next;    // +0x10
    char data[];         // +0x18
};

struct ext {
    struct ext *next;    // +0x00
    char data[];         // +0x08
};