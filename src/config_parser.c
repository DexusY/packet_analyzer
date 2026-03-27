#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE
#endif
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include "config_parser.h"

#include <ctype.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MAX_SECTIONS 32
#define MAX_KEYS     8
#define MAX_LINE     256

typedef struct {
    char key[64];
    char value[64];
} kv_t;

typedef struct {
    char name[64];
    kv_t entries[MAX_KEYS];
    int  count;
} section_t;

static section_t sections[MAX_SECTIONS];
static int       section_count;

/* ------------------------------------------------------------------ */
/*  helpers                                                            */
/* ------------------------------------------------------------------ */

static char *strip(char *s)
{
    while (isspace((unsigned char)*s)) s++;
    char *end = s + strlen(s) - 1;
    while (end > s && isspace((unsigned char)*end)) *end-- = '\0';
    return s;
}

static section_t *find_section(const char *name)
{
    for (int i = 0; i < section_count; i++) {
        if (strcmp(sections[i].name, name) == 0)
            return &sections[i];
    }
    return NULL;
}

static const char *section_value(const section_t *sec, const char *key)
{
    for (int i = 0; i < sec->count; i++) {
        if (strcmp(sec->entries[i].key, key) == 0)
            return sec->entries[i].value;
    }
    return NULL;
}

/* ------------------------------------------------------------------ */
/*  public API                                                         */
/* ------------------------------------------------------------------ */

int config_load(const char *path)
{
    FILE *fp = fopen(path, "r");
    if (!fp) {
        fprintf(stderr, "[config] cannot open %s: %s\n", path, strerror(errno));
        return -1;
    }

    section_count = 0;
    section_t *cur = NULL;
    char line[MAX_LINE];

    while (fgets(line, sizeof(line), fp)) {
        char *s = strip(line);

        /* skip empty lines and comments */
        if (*s == '\0' || *s == '#')
            continue;

        /* section header */
        if (*s == '[') {
            char *end = strchr(s, ']');
            if (!end) continue;
            *end = '\0';
            char *name = strip(s + 1);

            if (section_count >= MAX_SECTIONS) {
                fprintf(stderr, "[config] too many sections (max %d)\n", MAX_SECTIONS);
                break;
            }
            cur = &sections[section_count++];
            memset(cur, 0, sizeof(*cur));
            strncpy(cur->name, name, sizeof(cur->name) - 1);
            cur->name[sizeof(cur->name) - 1] = '\0';
            continue;
        }

        /* key=value */
        if (!cur) continue;
        char *eq = strchr(s, '=');
        if (!eq) continue;
        *eq = '\0';

        char *key = strip(s);
        char *val = strip(eq + 1);

        if (cur->count >= MAX_KEYS) continue;

        kv_t *kv = &cur->entries[cur->count++];
        strncpy(kv->key,   key, sizeof(kv->key)   - 1);
        kv->key[sizeof(kv->key) - 1] = '\0';
        strncpy(kv->value, val, sizeof(kv->value) - 1);
        kv->value[sizeof(kv->value) - 1] = '\0';
    }

    fclose(fp);
    return 0;
}

int config_get(const char *section, detector_config_t *out)
{
    const section_t *sec = find_section(section);
    if (!sec) return -1;

    const char *v;

    if ((v = section_value(sec, "enabled")))
        out->enabled = atoi(v);

    if ((v = section_value(sec, "threshold")))
        out->threshold = (uint32_t)strtoul(v, NULL, 10);

    if ((v = section_value(sec, "window_seconds")))
        out->window_seconds = (uint32_t)strtoul(v, NULL, 10);

    if ((v = section_value(sec, "completion_ratio")))
        out->completion_ratio = strtof(v, NULL);

    if ((v = section_value(sec, "ban_duration")))
        out->ban_duration = (uint32_t)strtoul(v, NULL, 10);

    return 0;
}

void config_free(void)
{
    section_count = 0;
    memset(sections, 0, sizeof(sections));
}
