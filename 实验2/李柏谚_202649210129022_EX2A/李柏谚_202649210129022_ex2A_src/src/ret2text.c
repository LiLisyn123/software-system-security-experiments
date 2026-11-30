#include <stdio.h>
#include <stdlib.h>

extern char *gets(char *s);

__attribute__((noinline, used)) void backdoor(void) {
    system("/bin/sh");
}

__attribute__((noinline)) void vuln(void) {
    char buf[64];
    gets(buf);
}

int main(void) {
    puts("ret2text: input:");
    vuln();
    puts("bye");
    return 0;
}
