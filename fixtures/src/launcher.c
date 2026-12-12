/* Stand-in for a Launch4j launcher: the build appends a JAR to this exe. */
#include <stdio.h>

static const char marker[] = "launch4j";

int main(void)
{
    puts(marker);
    return 1;
}
