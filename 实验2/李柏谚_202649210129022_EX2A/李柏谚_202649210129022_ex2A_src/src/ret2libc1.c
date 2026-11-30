#include <stdio.h>
#include <stdlib.h>

extern char *gets(char *s);

char binsh[] = "/bin/sh";

__attribute__((noinline, used)) void helper(void) {
    system(binsh);
}

__attribute__((noinline)) void vuln(void) {
    char buf[64];
    gets(buf);
}

int main(void) {
    vuln();
    return 0;
}
