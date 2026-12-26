
#include "Cog/sithCog.h"
#include "Cog/sithCogExec.h"

#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <limits.h>
#include <errno.h>

#if defined(PLATFORM_CURL) && defined(SDL2_RENDER)

#include "SDL2_helper.h"
#include "Platform/Common/stdEmbeddedRes.h"
#include <curl/curl.h>

#define N 16
#define LIMIT 65536

/* ============================================================
 * COGNet
 *
 * Asynchronous HTTP and HTTPS client for COG scripts.
 *
 * All COG access is on the game thread.
 * Workers own their request slot until joined.
 * ============================================================ */

typedef struct
{
    sithCog *owner;
    int id;

    SDL_Thread *thread;
    SDL_AtomicInt done;

    int started;
    int error;
    long status;

    char url[2048];
    char method[8];
    char body[LIMIT];
    char response[LIMIT + 1];

    size_t used;

    struct curl_slist *headers;
    char *ca;

} Request;

static Request slots[N];
static int serial;
static int curl_ready;

/* ============================================================
 * URL validation
 * ============================================================ */

static int allowed(const char *url)
{
    if (!url || !url[0])
        return 0;

    if (strpbrk(url, "\r\n\t"))
        return 0;

    return !strncmp(url, "https://", 8)
        || !strncmp(url, "http://", 7);
}

/* ============================================================
 * Request management
 * ============================================================ */

static Request *lookup(sithCog *c, int id)
{
    int i;

    if (id <= 0)
        return NULL;

    for (i = 0; i < N; i++)
    {
        if (slots[i].owner == c && slots[i].id == id)
            return &slots[i];
    }

    return NULL;
}

static void clear(Request *r)
{
    if (r->thread)
        SDL_WaitThread(r->thread, NULL);

    curl_slist_free_all(r->headers);
    free(r->ca);

    memset(r, 0, sizeof(*r));
}

void sithCogNet_Reset(void)
{
    int i;

    for (i = 0; i < N; i++)
    {
        if (slots[i].owner)
            clear(&slots[i]);
    }
}

/* ============================================================
 * HTTP response callback
 * ============================================================ */

static size_t receive(char *p, size_t s, size_t n, void *u)
{
    Request *r = (Request *)u;
    size_t k;

    if (s && n > (LIMIT - r->used) / s)
        return 0;

    k = s * n;

    memcpy(r->response + r->used, p, k);

    r->used += k;
    r->response[r->used] = 0;

    return k;
}

/* ============================================================
 * HTTP worker thread
 * ============================================================ */

static int worker(void *u)
{
    Request *r = (Request *)u;

    CURL *h = curl_easy_init();
    CURLcode e = CURLE_FAILED_INIT;

    if (h)
    {
#define OPT(k,v) do { \
    e = curl_easy_setopt(h,k,v); \
    if (e != CURLE_OK) goto finish; \
} while (0)

        OPT(CURLOPT_URL, r->url);

        /* Allow HTTP and HTTPS only. */
        OPT(
            CURLOPT_PROTOCOLS,
            (long)(CURLPROTO_HTTP | CURLPROTO_HTTPS)
        );

        OPT(CURLOPT_FOLLOWLOCATION, 0L);
        OPT(CURLOPT_PROXY, "");
        OPT(CURLOPT_NOSIGNAL, 1L);

        /* Timeouts in milliseconds. */
        OPT(CURLOPT_CONNECTTIMEOUT_MS, 3000L);
        OPT(CURLOPT_TIMEOUT_MS, 10000L);

        /* Retain HTTPS certificate verification. */
        OPT(CURLOPT_SSL_VERIFYPEER, 1L);
        OPT(CURLOPT_SSL_VERIFYHOST, 2L);

        OPT(CURLOPT_WRITEFUNCTION, receive);
        OPT(CURLOPT_WRITEDATA, r);

        OPT(CURLOPT_HTTPHEADER, r->headers);
        OPT(CURLOPT_CUSTOMREQUEST, r->method);

#ifndef PLATFORM_NO_CACERT_BLOB

        if (r->ca)
        {
            struct curl_blob blob;

            blob.data = r->ca;
            blob.len = strlen(r->ca);
            blob.flags = CURL_BLOB_COPY;

            OPT(CURLOPT_CAINFO_BLOB, &blob);
        }

#endif

        if (strcmp(r->method, "GET"))
        {
            OPT(CURLOPT_POSTFIELDS, r->body);
            OPT(CURLOPT_POSTFIELDSIZE, (long)strlen(r->body));
        }

        printf(
            "[COGNet] Request %d: %s\n",
            r->id,
            r->method
        );

        fflush(stdout);

        e = curl_easy_perform(h);

        curl_easy_getinfo(
            h,
            CURLINFO_RESPONSE_CODE,
            &r->status
        );

finish:

        curl_easy_cleanup(h);

#undef OPT
    }

    r->error = (int)e;

    printf(
        "[COGNet] Request %d completed: HTTP %ld, CURL %d\n",
        r->id,
        r->status,
        r->error
    );

    if (e != CURLE_OK)
    {
        printf(
            "[COGNet] CURL error: %s\n",
            curl_easy_strerror(e)
        );
    }

    fflush(stdout);

    SDL_SetAtomicInt(&r->done, 1);

    return 0;
}

/* ============================================================
 * HttpCreate()
 *
 * Returns a request ID, or -1 on failure.
 * ============================================================ */

static void create(sithCog *c)
{
    int i;

    if (serial < INT_MAX)
    {
        for (i = 0; i < N; i++)
        {
            if (!slots[i].owner)
            {
                Request *r = &slots[i];

                r->owner = c;
                r->id = ++serial;

                strcpy(r->method, "GET");

                printf(
                    "[COGNet] Created request %d in slot %d\n",
                    r->id,
                    i
                );

                fflush(stdout);

                sithCogExec_PushInt(c, r->id);

                return;
            }
        }
    }

    printf("[COGNet] Request creation failed\n");
    fflush(stdout);

    sithCogExec_PushInt(c, -1);
}

/* ============================================================
 * HttpSetUrl()
 * HttpSetMethod()
 * HttpSetBody()
 *
 * Returns 1 on success, 0 on failure.
 * ============================================================ */

static void setfield(sithCog *c, int field)
{
    const char *v = sithCogExec_PopString(c);

    Request *r = lookup(
        c,
        sithCogExec_PopInt(c)
    );

    int ok = 0;

    if (r && !r->started && v)
    {
        /* URL */
        if (field == 0)
        {
            if (strlen(v) < sizeof(r->url) && allowed(v))
            {
                strcpy(r->url, v);

                ok = 1;
            }
            else
            {
                printf("[COGNet] Invalid HTTP or HTTPS URL\n");
                fflush(stdout);
            }
        }

        /* HTTP method */
        if (field == 1 &&
            (!strcmp(v, "GET") ||
             !strcmp(v, "POST") ||
             !strcmp(v, "PUT") ||
             !strcmp(v, "PATCH") ||
             !strcmp(v, "DELETE")))
        {
            strcpy(r->method, v);

            ok = 1;
        }

        /* Request body */
        if (field == 2 && strlen(v) < sizeof(r->body))
        {
            strcpy(r->body, v);

            ok = 1;
        }
    }

    sithCogExec_PushInt(c, ok);
}

static void url(sithCog *c)
{
    setfield(c, 0);
}

static void method(sithCog *c)
{
    setfield(c, 1);
}

static void body(sithCog *c)
{
    setfield(c, 2);
}

/* ============================================================
 * HttpSetHeader()
 *
 * Arguments: request, header name, header value
 * Returns 1 on success, 0 on failure.
 * ============================================================ */

static void header(sithCog *c)
{
    const char *v = sithCogExec_PopString(c);
    const char *k = sithCogExec_PopString(c);

    Request *r = lookup(
        c,
        sithCogExec_PopInt(c)
    );

    int ok = 0;
    char line[4096];

    if (r && !r->started && k && v &&
        (!strcmp(k, "Content-Type") ||
         !strcmp(k, "Accept") ||
         !strcmp(k, "Authorization")) &&
        !strpbrk(v, "\r\n") &&
        strlen(v) < 4000)
    {
        struct curl_slist *h;

        snprintf(
            line,
            sizeof(line),
            "%s: %s",
            k,
            v
        );

        h = curl_slist_append(r->headers, line);

        if (h)
        {
            r->headers = h;

            ok = 1;
        }
    }

    sithCogExec_PushInt(c, ok);
}

/* ============================================================
 * HttpExecute()
 *
 * Starts the asynchronous request.
 * Returns 1 on success, 0 on failure.
 * ============================================================ */

static void execute(sithCog *c)
{
    Request *r = lookup(
        c,
        sithCogExec_PopInt(c)
    );

    int ok = 0;

    if (!curl_ready)
    {
        if (curl_global_init(CURL_GLOBAL_DEFAULT) == CURLE_OK)
        {
            curl_ready = 1;

            printf("[COGNet] CURL initialised\n");
        }
        else
        {
            printf("[COGNet] CURL initialisation failed\n");
        }

        fflush(stdout);
    }

    if (r && !r->started && allowed(r->url) && curl_ready)
    {
#ifndef PLATFORM_NO_CACERT_BLOB

        if (!strncmp(r->url, "https://", 8))
        {
            r->ca = stdEmbeddedRes_Load(
                "ssl/cacert.pem",
                NULL
            );
        }

#endif

        r->started = 1;

        r->thread = SDL_CreateThread(
            worker,
            "COGNet",
            r
        );

        if (r->thread)
        {
            ok = 1;
        }
        else
        {
            r->error = CURLE_FAILED_INIT;

            SDL_SetAtomicInt(&r->done, 1);

            printf("[COGNet] Failed to create worker thread\n");
        }
    }

    if (!ok)
    {
        printf("[COGNet] HttpExecute failed\n");
        fflush(stdout);
    }

    sithCogExec_PushInt(c, ok);
}

/* ============================================================
 * HTTP result functions
 *
 * kind 0: Completion status
 * kind 1: HTTP status code
 * kind 2: CURL error code
 * kind 3: Integer response body
 * ============================================================ */

static void result(sithCog *c, int kind)
{
    Request *r = lookup(
        c,
        sithCogExec_PopInt(c)
    );

    int v = -1;

    if (r)
    {
        int done = SDL_GetAtomicInt(&r->done);

        if (kind == 0)
        {
            v = done;
        }
        else if (done)
        {
            if (kind == 1)
            {
                v = (int)r->status;
            }

            if (kind == 2)
            {
                v = r->error;
            }

            if (kind == 3 && !r->error)
            {
                char *end;
                long x;

                errno = 0;

                x = strtol(r->response, &end, 10);

                if (errno != ERANGE &&
                    end != r->response &&
                    x >= INT_MIN &&
                    x <= INT_MAX)
                {
                    v = (int)x;
                }
            }
        }
    }

    sithCogExec_PushInt(c, v);
}

static void complete(sithCog *c)
{
    result(c, 0);
}

static void status(sithCog *c)
{
    result(c, 1);
}

static void error(sithCog *c)
{
    result(c, 2);
}

static void integer(sithCog *c)
{
    result(c, 3);
}

/* ============================================================
 * HttpDestroy()
 *
 * Releases a request slot.
 * Active requests cannot be destroyed until complete.
 * ============================================================ */

static void destroy(sithCog *c)
{
    Request *r = lookup(
        c,
        sithCogExec_PopInt(c)
    );

    int ok = r &&
        (!r->started || SDL_GetAtomicInt(&r->done));

    if (ok)
    {
        printf(
            "[COGNet] Destroying request %d\n",
            r->id
        );

        fflush(stdout);

        clear(r);
    }

    sithCogExec_PushInt(c, ok);
}

/* ============================================================
 * Register COG verbs
 * ============================================================ */

void sithCogNet_Register(SithCogSymbolTable *t)
{
#define REG(n,f) sithCog_RegisterFunction(t,f,n)

    REG("httpcreate", create);
    REG("httpseturl", url);
    REG("httpsetmethod", method);
    REG("httpsetbody", body);
    REG("httpsetheader", header);
    REG("httpexecute", execute);
    REG("httpiscomplete", complete);
    REG("httpgetstatus", status);
    REG("httpgeterror", error);
    REG("httpgetresponseint", integer);
    REG("httpdestroy", destroy);

#undef REG

    printf("[COGNet] HTTP verbs registered\n");
    printf("[COGNet] HTTP and HTTPS enabled\n");

    fflush(stdout);
}

#else

void sithCogNet_Reset(void)
{
}

void sithCogNet_Register(SithCogSymbolTable *t)
{
    (void)t;
}

#endif
