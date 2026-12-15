/*
 * lwan - web server
 * Copyright (c) 2025 L. A. F. Pereira <l@tia.mat.br>
 *
 * This program is free software; you can redistribute it and/or
 * modify it under the terms of the GNU General Public License
 * as published by the Free Software Foundation; either version 2
 * of the License, or any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program; if not, write to the Free Software
 * Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA  02110-1301, USA.
 */

#include <math.h>

#include "lwan.h"
#include "forth.h"
#include "gif.h"

/* Twister by boomlinde
 * https://forthsalon.appspot.com/haiku-view/ag5mb3J0aHNhbG9uLWhyZHISCxIFSGFpa3UYgICAvJXxgwsM
 */
static const char twister[] = ": t' t pi * 2 / ;\n"
": l * + sin ;\n"
": r t' 1 y t' + 4 l + 1.57 ;\n"
": x' x 4 * 2 - t' y 3 l + ;\n"
": v 2dup x' >= swap x' < * -rot swap - l ;\n"
": a r 4 l ; : b r 1 l ;\n"
": c r 2 l ; : d r 3 l ;\n"
"0 d a v a b v b c v c d v 0.1 0.2";

/* Clock Cutout by anonymous
 * https://forthsalon.appspot.com/haiku-view/ag5mb3J0aHNhbG9uLWhyZHISCxIFSGFpa3UYgICAgPeTkAoM
 */
static const char clock_cutout[] = ": n 1 + 2 / ;\n"
": xn x .5 - ;\n"
": yn y .5 - ;\n"
": r-at r> dup >r ;\n"
": x' ( t - x1 ) dup cos xn * swap sin yn * - ;\n"
": y' ( t - y1 ) dup sin xn * swap cos yn * + ;\n"
": line-test ( t p1 p2 - ) >r >r >r r-at y' abs 0.01 - 1 - negate 200 ** r> x' r> ( p2 ) - abs r> ( p1 ) < * ;\n"
": arc pi * 2 * 4.73 + ;\n"
": subs t arc .17 .26 line-test 10 / ;\n"
": ss t floor 60 / arc .14 .23 line-test 10 / ;\n"
": mm t 3600 / arc .12 .17 line-test 3 / ;\n"
": hh t 3600 / 12 / arc .05 .11 line-test ;\n"
": xy x 0.5 - y 0.5 - ;\n"
": rr xy 2 ** swap 2 ** + sqrt ;\n"
": ticks xy rr dup .39 > swap .43 < * >r atan2 6 * 1.4 + sin abs 200 ** 1.0 / r> * + ;\n"
": ticks2 xy rr dup .422 > swap .43 < * >r atan2 30 * 1.3 + sin abs 200 ** 1.0 / r> * + ;\n"
": circle rr dup .47 - abs 64 * -2 ** * + ;\n"
": pimpka rr 1.02 - abs 200 ** 2 / max ;\n"
": decor ticks ticks2 circle pimpka ;\n"
"ss subs .5 * max decor\n"
"mm subs .25 * max decor\n"
"hh subs .8 * max decor\n"
"1 swap - rot\n"
"1 swap - rot\n"
"1 swap - rot\n"
"1 x .5 - 2 * dup * y .5 - 2 * dup * + 8 pow -\n";

/* Night Road by Manwe
 * https://forthsalon.appspot.com/haiku-view/ag5mb3J0aHNhbG9uLWhyZHISCxIFSGFpa3UYgICAgIC51AoM
 */
static const char road[] =
    " 1 y 2 * - x y 2 * 8 ** t 9 / sin * + .5 - abs 2dup > .5 y - * -rot 45 * "
    "> 3 1 y 1.8 * - / t 1 mod 6 * + floor 2 mod 1 y 1.8 "
    "* - * 4 / * + dup 0 = .5 y - * .75 ** y .5 < * over + over 1 x t 9 / cos "
    "+ 12 * sin 30 / y .6 - < * + 1.5 y 1.3 * - y .5 > * -\n";

static void destroy_forth_ctx(void *p) { forth_free(p); }
static void destroy_gif_writer(void *p)
{
    GifEnd(p);
    free(p);
}

static struct timespec current_precise_monotonic_timespec(void)
{
    struct timespec now;

    if (UNLIKELY(clock_gettime(CLOCK_MONOTONIC, &now) < 0)) {
        lwan_log_perror("clock_gettime");
        return (struct timespec){};
    }

    return now;
}

static double elapsed_time_ms(const struct timespec then)
{
    const struct timespec now = current_precise_monotonic_timespec();
    struct timespec diff = {
        .tv_sec = now.tv_sec - then.tv_sec,
        .tv_nsec = now.tv_nsec - then.tv_nsec,
    };

    if (diff.tv_nsec < 0) {
        diff.tv_sec--;
        diff.tv_nsec += 1000000000l;
    }

    return (double)diff.tv_sec * 1000.0 + (double)diff.tv_nsec / 1000000.0;
}

LWAN_HANDLER_ROUTE(benchmark, "/benchmark")
{
    struct forth_ctx *f = forth_new();
    coro_defer(request->conn->coro, destroy_forth_ctx, f);

    if (!forth_parse_string(f, twister))
        return HTTP_INTERNAL_ERROR;

    const int n_frames = 100;
    const int width = 256, height = 256;
    struct timespec before = current_precise_monotonic_timespec();

    for (int frame = 0; frame < n_frames; frame++) {
        struct forth_vars vars = {.t = frame * 0.016, .dt = 0.016};
        forth_run_frame(f, &vars);

        for (int y = 0; y < height; y++) {
            vars.y = (double)(height - 1 - y) / height;
            forth_run_row(f, &vars);

            for (int x = 0; x < width; x++) {
                vars.x = (double)x / width;
                if (!forth_run(f, &vars))
                    return HTTP_INTERNAL_ERROR;
            }
        }
    }

    double ms = elapsed_time_ms(before);

    response->mime_type = "text/plain";
    lwan_strbuf_printf(response->buffer,
                       "100 frames (256x256): %.2f ms (%.3f ms/frame, %.1f Mpixels/s)",
                       ms, ms / n_frames, (n_frames * width * height) / (ms * 1000.0));

    return HTTP_OK;
}

static inline uint8_t clamp_u8(double v)
{
    if (!(v > 0.0))
        return 0;
    return v >= 1.0 ? 255 : (uint8_t)round(v * 255.0);
}

static enum lwan_http_status demo
    (struct lwan_request *request,
     struct lwan_response *response,
     const char *which)
{
    struct forth_ctx *f = forth_new();
    double current_time = (int32_t)time(NULL);

    coro_defer(request->conn->coro, destroy_forth_ctx, f);

    if (!forth_parse_string(f, which))
        return HTTP_INTERNAL_ERROR;

    uint8_t *frame_buffer = coro_malloc(request->conn->coro, 256 * 256 * 4);
    if (!frame_buffer)
        return HTTP_INTERNAL_ERROR;

    response->mime_type = "image/gif";

    if (!lwan_response_set_chunked(request, HTTP_OK))
        return HTTP_INTERNAL_ERROR;

    GifWriter *writer = coro_malloc_full(request->conn->coro, sizeof(*writer),
                                         destroy_gif_writer);

    GifBegin(writer, response->buffer, 256, 256, 2, 8, true);

    struct forth_vars vars = {
        .dt = 0.016,
    };

    for (int frame = 0; frame < 1000; frame++) {
        vars.t = current_time;
        forth_run_frame(f, &vars);

        for (int y = 0; y < 256; y++) {
            vars.y = (255 - y) / 256.;
            forth_run_row(f, &vars);

            for (int x = 0; x < 256; x++) {
                uint8_t *pixel = &frame_buffer[4 * (y * 256 + x)];
                size_t len;

                vars.x = x / 256.;

                if (!forth_run(f, &vars))
                    return HTTP_INTERNAL_ERROR;

                len = forth_d_stack_len(f, &vars);
                if (len < 1 || len > 4)
                    return HTTP_INTERNAL_ERROR;

                pixel[0] = pixel[1] = pixel[2] = 0;
                pixel[3] = 255;

                switch (len) {
                case 4:
                    pixel[3] = clamp_u8(forth_d_stack_pop(&vars));
                    /* fallthrough */
                case 3:
                    pixel[2] = clamp_u8(forth_d_stack_pop(&vars));
                    /* fallthrough */
                case 2:
                    pixel[1] = clamp_u8(forth_d_stack_pop(&vars));
                    /* fallthrough */
                case 1:
                    pixel[0] = clamp_u8(forth_d_stack_pop(&vars));
                    break;
                }
            }
        }

        GifWriteFrame(writer, frame_buffer, 256, 256, 2, 8, true);
        lwan_response_send_chunk(request);
        lwan_request_sleep(request, 16);
        current_time += vars.dt;
    }

    return HTTP_OK;
}

LWAN_HANDLER_ROUTE(twister, "/twister")
{
    return demo(request, response, twister);
}

LWAN_HANDLER_ROUTE(road, "/road")
{
    return demo(request, response, road);
}

LWAN_HANDLER_ROUTE(clockcutout, "/clockcutout")
{
    return demo(request, response, clock_cutout);
}

int main(void) { return lwan_main(); }
