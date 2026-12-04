// BridgeBase.h includes <RTClib.h> (Adafruit RTClib) for DateTime in getLogDateTime(). The sensor
// oracle's stand-in has the part used here (hour/minute/second/day/month/year from a unix time).
#pragma once
#include "../sshim/RTClib.h"
