#pragma once
#include "rules_engine.h"
#include <libwebsockets.h>
#include <string>

// State of one request while its body arrives.
struct Request {
    std::string body;
    bool        is_reload{false}; // true for POST /admin/reload
};

// Per-session area of libwebsockets. It is zeroed and freed as raw memory,
// without constructor or destructor, hence the plain pointer.
struct SessionData {
    Request* request;
};

// lws protocol definition — register this in the lws_protocols array in main.
extern const lws_protocols http_protocol;

// The RulesEngine pointer is passed via lws_context user data.
// http_callback reads it as: static_cast<RulesEngine*>(lws_context_user(lws_get_context(wsi)))
int http_callback(lws* wsi, lws_callback_reasons reason,
                  void* user, void* in, size_t len);
