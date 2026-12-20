/* Real glibc-linked PIE binary: classic CTF strcmp password vault.
 * Exercises Sledge's symbolic libc strcmp model on a real gcc PIE binary. */
#include <string.h>
#include <unistd.h>

static const char flag[] = "FLAG{pie_vault_unlocked}\n";

__attribute__((noinline))
void win(void) {
    if (write(1, flag, sizeof(flag) - 1) < 0) {
        _exit(1);
    }
    _exit(0);
}

int main(void) {
    char buf[32];
    memset(buf, 0, sizeof(buf));
    if (read(0, buf, 24) <= 0) return 1;
    if (strcmp(buf, "SLEDGE{pie_vault_ok}") == 0) {
        win();
    }
    return 1;
}
