#pragma once
#ifndef IS_ENABLED
#define IS_ENABLED(value) (value)
#endif
#define ARG_UNUSED(value) ((void)(value))
#ifndef MIN
#define MIN(a, b) (((a) < (b)) ? (a) : (b))
#endif
#ifndef MAX
#define MAX(a, b) (((a) > (b)) ? (a) : (b))
#endif
