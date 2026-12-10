#include <string.h>

void copy(char *input)
{
    char buf[8];
    strcpy(buf, input);   /* no length check */
}
