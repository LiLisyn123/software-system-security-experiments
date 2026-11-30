#include <stdio.h>
#include <stdlib.h>

extern char *gets(char *s);

char bss[32];

__attribute__((noinline, used)) void helper(void) {
    system(bss);
}

__attribute__((noinline)) void vuln(void) {
    char buf[64];
    gets(buf);
}

int main(void) {
    vuln();
    return 0;
}
