/* embed.c - turn stdin into a C byte array:  embed NAME < file > file.h */
#include <stdio.h>
#ifdef _WIN32
#include <fcntl.h>
#include <io.h>
#endif

int main(int argc, char **argv)
{
    int c;
    unsigned long n = 0;
    const char *name = argc > 1 ? argv[1] : "data";

#ifdef _WIN32
    _setmode(_fileno(stdin), _O_BINARY);   /* otherwise Ctrl-Z / CRLF handling corrupts the data */
#endif

    printf("static const unsigned char %s[] = {\n", name);
    while ((c = getchar()) != EOF) {
        printf("0x%02x,", c);
        if (++n % 16 == 0) putchar('\n');
    }
    printf("0x00};\nstatic const unsigned long %s_len = %lu;\n", name, n);
    return 0;
}
