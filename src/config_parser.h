#ifndef TCPWATCH_CONFIG_PARSER_H
#define TCPWATCH_CONFIG_PARSER_H

#include "../modules/detector.h"

/*
 * Parse an INI-style config file and retrieve per-detector settings.
 *
 * config_load()  — reads the file into an internal table.  Returns 0 on
 *                  success, -1 on error (file not found, parse error).
 *
 * config_get()   — looks up a section by name (e.g. "syn_flood") and fills
 *                  *out with the values found.  Fields not present in the
 *                  file are left untouched, so callers should pre-fill *out
 *                  with defaults before calling this.
 *                  Returns 0 if the section was found, -1 otherwise.
 *
 * config_free()  — releases internal storage.
 */

int  config_load(const char *path);
int  config_get(const char *section, detector_config_t *out);
void config_free(void);

#endif /* TCPWATCH_CONFIG_PARSER_H */
