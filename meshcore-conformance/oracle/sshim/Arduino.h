// Arduino.h for the sensor oracle: the shared shim plus the two Arduino RNG calls ArduinoHelpers.h's
// StdRNG names (never called: the harness uses its scripted RNG).
#pragma once
#include_next <Arduino.h>
inline void randomSeed(long) {}
inline long random(long, long) { return 0; }
#include <algorithm>
#include <cmath>
using std::abs;
template <class T, class U>
constexpr auto min(T a, U b) -> decltype(a < b ? a : b) { return a < b ? a : b; }
template <class T, class U>
constexpr auto max(T a, U b) -> decltype(a < b ? b : a) { return a < b ? b : a; }
#define constrain(x, lo, hi) ((x) < (lo) ? (lo) : ((x) > (hi) ? (hi) : (x)))
// Arduino core constant (Arduino.h); GPSLocHelper.h uses it for the GPS movement alerts.
#define PI 3.1415926535897932384626433832795
