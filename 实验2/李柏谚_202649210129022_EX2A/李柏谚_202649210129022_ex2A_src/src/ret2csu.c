#include <stdio.h>
#include <unistd.h>

extern char *gets(char *s);

char bss[64];

__attribute__((noinline, used)) void helper(void) {
    write(1, "x", 1);
}

__attribute__((noinline)) void vuln(void) {
    char buf[64];
    gets(buf);
}

int main(void) {
    setbuf(stdout, NULL);
    vuln();
    return 0;
}
