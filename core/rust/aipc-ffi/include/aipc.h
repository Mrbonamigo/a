#ifndef AIPC_V2_H
#define AIPC_V2_H

#ifdef __cplusplus
extern "C" {
#endif

/* ABI v1: both input and output are UTF-8 JSON using aipc.compile.v1. */
char *aipc_compile_json(const char *request_json);
char *aipc_node_health_json(void);
void aipc_string_free(char *value);

#ifdef __cplusplus
}
#endif

#endif
