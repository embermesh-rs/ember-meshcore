// NRF52 Adafruit_LittleFS stand-in (IdentityStore.h / CommonCLI.cpp pick it for NRF52_PLATFORM): the
// in-memory McxFS with the Adafruit open modes.
#pragma once
#include "mcx_fs.h"
#define FILE_O_WRITE "w"
#define FILE_O_READ "r"
namespace Adafruit_LittleFS_Namespace {}
typedef McxFS Adafruit_LittleFS;
