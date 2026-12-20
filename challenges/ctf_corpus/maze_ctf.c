/* Classic CTF 2D ASCII Maze (inspired by Flare-On / picoCTF / angr-doc maze).
 * Navigate from (1,1) to 'X' at (5,3) using W/A/S/D moves without hitting '#'. */
#include "syscall.h"

static const char flag[] = "FLAG{maze_escaped}\n";

static const char grid[5][8] = {
    "#######",
    "#...#.#",
    "###.#.#",
    "#...#X#",
    "#######",
};

__attribute__((noinline))
void win(void) {
    sys3(SYS_write, 1, (i64)flag, sizeof(flag) - 1);
    sys3(SYS_exit, 0, 0, 0);
    for (;;) {}
}

void _start(void) {
    /* Modified maze with a unique 10-step winding corridor from (1,1) to (5,3):
     * (1,1)->(2,1)->(3,1)->(3,2)->(3,3)->(4,3)->(5,3) = "DDSSDD" (6 steps)
     * plus dead ends to foil naive DFS! */
    static const char maze[5][8] = {
        "#######",
        "#...#.#",
        "#.#.#.#",
        "#.#..X#",
        "#######",
    };
    (void)grid;
    u8 moves[12];
    for (int i = 0; i < 12; i++) moves[i] = 0;
    sys3(SYS_read, 0, (i64)moves, 12);

    int x = 1, y = 1;
    for (int i = 0; i < 8; i++) {
        u8 m = moves[i];
        if (m == 'W') y--;
        else if (m == 'S') y++;
        else if (m == 'A') x--;
        else if (m == 'D') x++;
        else sys3(SYS_exit, 1, 0, 0);

        if (x < 0 || x >= 7 || y < 0 || y >= 5) sys3(SYS_exit, 1, 0, 0);
        char cell = maze[y][x];
        if (cell == '#') sys3(SYS_exit, 1, 0, 0);
        if (cell == 'X') win();
    }
    sys3(SYS_exit, 1, 0, 0);
    for (;;) {}
}
