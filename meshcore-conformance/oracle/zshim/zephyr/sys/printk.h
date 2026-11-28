/* Host stub: ZephCore Utils.cpp prints only on its crypto-panic path, which the oracle never reaches. */
#pragma once
#include <stdio.h>
#define printk(...) fprintf(stderr, __VA_ARGS__)
