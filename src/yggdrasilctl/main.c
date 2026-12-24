/* yggdrasilctl-c — admin CLI client for a running yggdrasil node.
 * C port of cmd/yggdrasilctl (yggdrasil-go v0.5.16, release behavior).
 * Contract item 2.11 (Я-2.11.1..Я-2.11.8). */
#include "yggdrasil/ctlcore.h"

int main(int argc, char **argv)
{
    return ctl_run(argc, argv, stdout, stderr);
}
