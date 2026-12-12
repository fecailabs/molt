/* Console fixture: prints its arguments and exits with status 0. */
#include <stdio.h>

int main(int argc, char **argv)
{
    printf("molt-fixture");
    for (int i = 1; i < argc; i++)
        printf(" [%s]", argv[i]);
    printf("\n");
    return 0;
}
