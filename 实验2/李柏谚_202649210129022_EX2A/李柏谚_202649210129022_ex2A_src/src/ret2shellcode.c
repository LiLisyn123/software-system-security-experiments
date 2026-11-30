#include <stdio.h>
#include <string.h>
#include <sys/mman.h>

extern char *gets(char *s);

__attribute__((noinline)) void vuln(void *exec) {
    char buf[64];
    gets(buf);
    memcpy(exec, buf, sizeof(buf));
}

int main(void) {
    void *exec = mmap((void *)0x13370000, 0x1000,
                      PROT_READ | PROT_WRITE | PROT_EXEC,
                      MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
    if (exec == MAP_FAILED) {
        perror("mmap");
        return 1;
    }
    puts("ret2shellcode: input shellcode:");
    vuln(exec);
    puts("bye");
    return 0;
}
