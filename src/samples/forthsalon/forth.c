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
 * Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA  02110-1301,
 * USA.
 */

/*
 * This is a FORTH dialect compatible with the Forth Salon[1] dialect,
 * to be used as a pixel shader in art projects.
 * [1] https://forthsalon.appspot.com
 */

#define _GNU_SOURCE
#include <assert.h>
#include <ctype.h>
#include <errno.h>
#include <math.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>

#include "hash.h"
#include "lwan-array.h"
#include "lwan-private.h"

#include "forth.h"

#define TAIL_CALL return
#if defined __has_attribute
#if __has_attribute(musttail)
#undef TAIL_CALL
#define TAIL_CALL __attribute__((musttail)) return
#endif
#endif

#define MAX_WORD_LEN 64

union forth_inst {
    void (*callback)(union forth_inst *,
                     double *d_stack,
                     struct forth_vars *vars);
    struct forth_code *code;
    double number;
    size_t pc;
};

DEFINE_ARRAY_TYPE(forth_code, union forth_inst)

struct forth_builtin {
    const char *name;

    union {
        void (*callback)(union forth_inst *,
                         double *d_stack,
                         struct forth_vars *vars);
        const char *(*callback_compiler)(struct forth_ctx *, const char *);
    };

    int d_pushes;
    int d_pops;
    int r_pushes;
    int r_pops;
};

struct forth_word {
    union {
        struct forth_code code;
        const struct forth_builtin *builtin;
    };

    /* name[0] is '\0' for built-in words; to get the name for those, go through
     * the builtin pointer. */
    char name[];
};

struct forth_ctx {
    union {
        struct {
            double d_stack[32];
            double r_stack[32];
        };
        struct {
            size_t j_stack[63];
            size_t *j;
        };
    };

    struct forth_word *defining_word;
    struct forth_word *main;
    struct hash *words;

    size_t row_entry_pc;
    size_t pixel_entry_pc;
};

static inline bool is_inside_word_def(const struct forth_ctx *ctx)
{
    return !ctx->defining_word || ctx->defining_word != ctx->main;
}

static inline bool is_word_builtin(const struct forth_word *w)
{
    return w->name[0] == '\0';
}

static inline bool is_word_compiler(const struct forth_word *w)
{
    const struct forth_builtin *b = w->builtin;
    return is_word_builtin(w) &&
           b >= SECTION_START_SYMBOL(forth_compiler_builtin, b) &&
           b < SECTION_STOP_SYMBOL(forth_compiler_builtin, b);
}

static const struct forth_builtin *find_builtin_by_callback(void *callback)
{
    const struct forth_builtin *iter;

    LWAN_SECTION_FOREACH (forth_builtin, iter) {
        if (iter->callback == callback)
            return iter;
    }
    LWAN_SECTION_FOREACH (forth_compiler_builtin, iter) {
        if (iter->callback_compiler == callback)
            return iter;
    }

    return NULL;
}

static void
op_number(union forth_inst *inst, double *d_stack, struct forth_vars *vars)
{
    *d_stack++ = inst[1].number;
    TAIL_CALL inst[2].callback(&inst[2], d_stack, vars);
}

static void
op_jump_if(union forth_inst *inst, double *d_stack, struct forth_vars *vars)
{
    size_t pc = (*--d_stack == 0.0) ? inst[1].pc : 2;
    TAIL_CALL inst[pc].callback(&inst[pc], d_stack, vars);
}

static void
op_jump(union forth_inst *inst, double *d_stack, struct forth_vars *vars)
{
    size_t pc = inst[1].pc;
    TAIL_CALL inst[pc].callback(&inst[pc], d_stack, vars);
}

static void
op_nop(union forth_inst *inst, double *d_stack, struct forth_vars *vars)
{
    TAIL_CALL inst[1].callback(&inst[1], d_stack, vars);
}

static void
op_cache_save(union forth_inst *inst, double *d_stack, struct forth_vars *vars)
{
    vars->cse_cache[inst[1].pc] = *--d_stack;
    TAIL_CALL inst[2].callback(&inst[2], d_stack, vars);
}

static void
op_cache_load(union forth_inst *inst, double *d_stack, struct forth_vars *vars)
{
    *d_stack++ = vars->cse_cache[inst[1].pc];
    TAIL_CALL inst[2].callback(&inst[2], d_stack, vars);
}

static void
op_cache_tee(union forth_inst *inst, double *d_stack, struct forth_vars *vars)
{
    vars->cse_cache[inst[1].pc] = *(d_stack - 1);
    TAIL_CALL inst[2].callback(&inst[2], d_stack, vars);
}

static void
op_call(union forth_inst *inst, double *d_stack, struct forth_vars *vars)
{
    *vars->c_sp++ = &inst[2];
    size_t pc = inst[1].pc;
    TAIL_CALL inst[pc].callback(&inst[pc], d_stack, vars);
}

static void op_ret(union forth_inst *inst __attribute__((unused)),
                   double *d_stack,
                   struct forth_vars *vars)
{
    union forth_inst *ret = *--vars->c_sp;
    TAIL_CALL ret->callback(ret, d_stack, vars);
}

static void op_frame_halt(union forth_inst *inst __attribute__((unused)),
                          double *d_stack __attribute__((unused)),
                          struct forth_vars *vars __attribute__((unused)))
{
    return;
}

static void op_row_halt(union forth_inst *inst __attribute__((unused)),
                        double *d_stack __attribute__((unused)),
                        struct forth_vars *vars __attribute__((unused)))
{
    return;
}

static void op_halt(union forth_inst *inst __attribute__((unused)),
                    double *d_stack,
                    struct forth_vars *vars)
{
    vars->final_d_stack_ptr = d_stack;
    vars->final_r_stack_ptr = vars->r_stack;
}

static void op_eval_code(union forth_inst *inst __attribute__((unused)),
                         double *d_stack __attribute__((unused)),
                         struct forth_vars *vars __attribute__((unused)))
{
    lwan_log_critical("eval_code instruction executed after inlining");
    __builtin_unreachable();
}

static bool check_stack_effects(const struct forth_ctx *ctx,
                                struct forth_word *w)
{
    const union forth_inst *inst;
    int items_in_d_stack = 0;
    int items_in_r_stack = 0;
    int items_stack[16];
    int n_items_stack = 0;
    const union forth_inst *call_stack[16];
    int n_call_stack = 0;

#define PUSH(item_)                                                            \
    do {                                                                       \
        if ((size_t)n_items_stack >= N_ELEMENTS(items_stack)) {                \
            lwan_log_error("if..else..then chain too deep");                   \
            return false;                                                      \
        }                                                                      \
        items_stack[n_items_stack++] = (item_);                                \
    } while (0)
#define POP()                                                                  \
    ({                                                                         \
        if (UNLIKELY(!n_items_stack)) {                                        \
            lwan_log_error("Unbalanced if..else..then");                       \
            return false;                                                      \
        }                                                                      \
        items_stack[--n_items_stack];                                          \
    })

    assert(!is_word_builtin(w));

    LWAN_ARRAY_FOREACH (&w->code, inst) {
        if (inst->callback == op_number) {
            items_in_d_stack++;
            inst++; /* skip number immediate */
            continue;
        }
        if (inst->callback == op_cache_load) {
            items_in_d_stack++;
            inst++; /* skip cache slot immediate */
            continue;
        }
        if (inst->callback == op_cache_save) {
            if (UNLIKELY(!items_in_d_stack)) {
                lwan_log_error("cache_save requires 1 item in D stack");
                return false;
            }
            items_in_d_stack--;
            inst++; /* skip cache slot immediate */
            continue;
        }
        if (inst->callback == op_cache_tee) {
            if (UNLIKELY(!items_in_d_stack)) {
                lwan_log_error("cache_tee requires 1 item in D stack");
                return false;
            }
            inst++; /* skip cache slot immediate */
            continue;
        }
        if (inst->callback == op_jump_if) {
            if (UNLIKELY(!items_in_d_stack)) {
                lwan_log_error("Word `if' requires 1 item(s) in the D stack");
                return false;
            }
            items_in_d_stack--;
            inst++; /* skip pc immediate */

            PUSH(items_in_d_stack);
            PUSH(items_in_r_stack);

            continue;
        }
        if (inst->callback == op_jump) {
            inst++; /* skip pc immediate */

            int else_items_in_d_stack = items_in_d_stack;
            int else_items_in_r_stack = items_in_r_stack;
            items_in_r_stack = POP();
            items_in_d_stack = POP();
            PUSH(else_items_in_d_stack);
            PUSH(else_items_in_r_stack);

            continue;
        }
        if (inst->callback == op_nop) {
            int else_items_in_r_stack = POP();
            int else_items_in_d_stack = POP();

            /* FIXME: this analysis is incomplete: some valid programs might
             * cause this error to be thrown.  For instance, the following
             * program:
             *
             *    condition if 10 then
             *    condition not if 20 then
             *
             * Is a perfectly valid program, and equivalent to the following
             * program if `condition` is side-effect free:
             *
             *    condition if 10 else 20 then
             *
             * Performing this kind of analysis without building a control
             * flow graph or something of the sort is pretty hard, and I
             * don't feel like this is really necessary right now.
             */
            if (UNLIKELY(items_in_r_stack != else_items_in_r_stack)) {
                lwan_log_error(
                    "Mismatch in number of items in the R stack for each "
                    "if..else..then block (%d vs %d items)",
                    items_in_r_stack, else_items_in_r_stack);
                return false;
            }
            if (UNLIKELY(items_in_d_stack != else_items_in_d_stack)) {
                lwan_log_error(
                    "Mismatch in number of items in the D stack for each "
                    "if..else..then block (%d vs %d items)",
                    items_in_d_stack, else_items_in_d_stack);
                return false;
            }
            continue; /* no immediate for nop */
        }
        if (inst->callback == op_call) {
            if (UNLIKELY(n_call_stack >= (int)N_ELEMENTS(call_stack)))
                return false;
            call_stack[n_call_stack++] =
                inst + 1;           /* loop's inst++ advances past pc */
            inst += inst[1].pc - 1; /* loop's inst++ lands at target */
            continue;
        }
        if (inst->callback == op_ret) {
            assert(n_call_stack > 0);
            inst = call_stack[--n_call_stack];
            continue;
        }
        if (inst->callback == op_frame_halt) {
            continue;
        }
        if (inst->callback == op_row_halt) {
            continue;
        }
        if (inst->callback == op_halt) {
            break;
        }
        if (UNLIKELY(inst->callback == op_eval_code)) {
            lwan_log_critical("eval_code after inlining");
            __builtin_unreachable();
        }

        /* all other built-ins */
        const struct forth_builtin *b =
            find_builtin_by_callback(inst->callback);
        if (UNLIKELY(!b)) {
            lwan_log_critical("Can't find builtin word by callback");
            __builtin_unreachable();
        }

        if (UNLIKELY(items_in_d_stack < b->d_pops)) {
            lwan_log_error("Word `%s' requires %d item(s) in the D stack",
                           b->name, b->d_pops);
            return false;
        }
        if (UNLIKELY(items_in_r_stack < b->r_pops)) {
            lwan_log_error("Word `%s' requires %d item(s) in the R stack",
                           b->name, b->r_pops);
            return false;
        }

        items_in_d_stack -= b->d_pops;
        items_in_d_stack += b->d_pushes;
        items_in_r_stack -= b->r_pops;
        items_in_r_stack += b->r_pushes;

        if (UNLIKELY(items_in_d_stack >= (int)N_ELEMENTS(ctx->d_stack))) {
            lwan_log_error(
                "Program would cause a stack overflow in the D stack");
            return false;
        }
        if (UNLIKELY(items_in_r_stack >= (int)N_ELEMENTS(ctx->r_stack))) {
            lwan_log_error(
                "Program would cause a stack overflow in the R stack");
            return false;
        }
    }

    if (UNLIKELY(items_in_d_stack >= (int)N_ELEMENTS(ctx->d_stack))) {
        lwan_log_error("Program would cause a stack overflow in the D stack");
        return false;
    }
    if (UNLIKELY(items_in_r_stack >= (int)N_ELEMENTS(ctx->r_stack))) {
        lwan_log_error("Program would cause a stack overflow in the R stack");
        return false;
    }

    if (UNLIKELY(items_in_d_stack < 0)) {
        lwan_log_error("Program would underflow the D stack");
        return false;
    }
    if (UNLIKELY(items_in_r_stack < 0)) {
        lwan_log_error("Program would underflow the R stack");
        return false;
    }

    return true;

#undef POP
#undef PUSH
}

#define JS_PUSH(val_)                                                          \
    ({                                                                         \
        if (j >= (jump_stack + N_ELEMENTS(jump_stack)))                        \
            return false;                                                      \
        *j++ = (val_);                                                         \
    })
#define JS_POP(val_)                                                           \
    ({                                                                         \
        if (j <= jump_stack)                                                   \
            return false;                                                      \
        *--j;                                                                  \
    })

#if defined(DUMP_CODE)
static void dump_code(const struct forth_code *code)
{
    const union forth_inst *inst;

    printf("dumping code @ %p\n", code);

    LWAN_ARRAY_FOREACH (code, inst) {
        printf("%08zu    ",
               forth_code_get_elem_index(code, (union forth_inst *)inst));

        if (inst->callback == op_number) {
            inst++;
            printf("number %lf\n", inst->number);
        } else if (inst->callback == op_cache_save) {
            inst++;
            printf("cache_save [%zu]\n", inst->pc);
        } else if (inst->callback == op_cache_load) {
            inst++;
            printf("cache_load [%zu]\n", inst->pc);
        } else if (inst->callback == op_cache_tee) {
            inst++;
            printf("cache_tee [%zu]\n", inst->pc);
        } else if (inst->callback == op_jump_if) {
            printf("if [next +%zu, abs %zu]\n", inst[1].pc,
                   forth_code_get_elem_index(code, (union forth_inst *)inst) +
                       inst[1].pc);
            inst++;
        } else if (inst->callback == op_jump) {
            printf("jump to +%zu, abs %zu\n", inst[1].pc,
                   forth_code_get_elem_index(code, (union forth_inst *)inst) +
                       inst[1].pc);
            inst++;
        } else if (inst->callback == op_halt) {
            printf("halt\n");
        } else if (inst->callback == op_frame_halt) {
            printf("frame_halt\n");
        } else if (inst->callback == op_row_halt) {
            printf("row_halt\n");
        } else if (inst->callback == op_call) {
            printf("call [+%zu, abs %zu]\n", inst[1].pc,
                   forth_code_get_elem_index(code, (union forth_inst *)inst) +
                       inst[1].pc);
            inst++;
        } else if (inst->callback == op_ret) {
            printf("ret\n");
        } else if (inst->callback == op_nop) {
            printf("nop\n");
        } else if (UNLIKELY(inst->callback == op_eval_code)) {
            lwan_log_critical("eval_code shouldn't exist here");
            __builtin_unreachable();
        } else {
            const struct forth_builtin *b =
                find_builtin_by_callback(inst->callback);
            if (b) {
                if (b->name[0] == ' ') {
                    printf("call private builtin '%s'\n", b->name + 1);
                } else {
                    printf("call builtin '%s'\n", b->name);
                }
            } else {
                printf("*** inconsistency; value = %zu ***\n", inst->pc);
            }
        }
    }
}
#endif

static inline void
run_from_pc(struct forth_ctx *ctx, struct forth_vars *vars, size_t pc)
{
    union forth_inst *instr = forth_code_get_elem(&ctx->main->code, pc);
    vars->r_stack = ctx->r_stack;
    vars->c_sp = vars->c_stack;
    instr->callback(instr, ctx->d_stack, vars);
}

bool forth_run_frame(struct forth_ctx *ctx, struct forth_vars *vars)
{
    if (ctx->row_entry_pc > 0)
        run_from_pc(ctx, vars, 0);
    vars->frame_cached = true;
    vars->row_cached = false;
    return true;
}

bool forth_run_row(struct forth_ctx *ctx, struct forth_vars *vars)
{
    if (ctx->pixel_entry_pc > ctx->row_entry_pc) {
        if (!vars->frame_cached)
            forth_run_frame(ctx, vars);
        run_from_pc(ctx, vars, ctx->row_entry_pc);
    }
    vars->row_cached = true;
    return true;
}

bool forth_run(struct forth_ctx *ctx, struct forth_vars *vars)
{
    if (!vars->frame_cached)
        forth_run_frame(ctx, vars);
    if (!vars->row_cached)
        forth_run_row(ctx, vars);
    run_from_pc(ctx, vars, ctx->pixel_entry_pc);
    return true;
}

static bool parse_number(const char *ptr, double *number)
{
    char *endptr;

    errno = 0;
    *number = strtod(ptr, &endptr);

    if (errno == ERANGE)
        return false;

    if (*endptr != '\0')
        return false;

    if (endptr == ptr)
        return false;

    return true;
}

static struct forth_word *new_builtin_word(struct forth_ctx *ctx,
                                           const struct forth_builtin *builtin)
{
    struct forth_word *word = malloc(sizeof(*word) + 1);
    if (UNLIKELY(!word))
        return NULL;

    word->builtin = builtin;
    word->name[0] = '\0';

    if (!hash_add(ctx->words, builtin->name, word))
        return word;

    free(word);
    return NULL;
}

static struct forth_word *new_user_word(struct forth_ctx *ctx, const char *name)
{
    const size_t len = strlen(name);
    if (UNLIKELY(len > MAX_WORD_LEN))
        return NULL;

    struct forth_word *word = malloc(sizeof(*word) + len + 1);
    if (UNLIKELY(!word))
        return NULL;

    memcpy(word->name, name, len);
    word->name[len] = '\0';

    forth_code_init(&word->code);

    if (!hash_add(ctx->words, word->name, word))
        return word;

    free(word);
    return NULL;
}

#define EMIT_GOTO(arg, oom_label)                                              \
    ({                                                                         \
        union forth_inst *emitted =                                            \
            forth_code_append(&ctx->defining_word->code);                      \
        if (UNLIKELY(!emitted))                                                \
            goto oom_label;                                                    \
        *emitted = (union forth_inst){arg};                                    \
        forth_code_get_elem_index(&ctx->defining_word->code, emitted);         \
    })

#define EMIT(arg)                                                              \
    ({                                                                         \
        __label__ oom;                                                         \
        size_t idx_ = EMIT_GOTO(arg, oom);                                     \
        if (0) {                                                               \
        oom:                                                                   \
            return 0;                                                          \
        }                                                                      \
        idx_;                                                                  \
    })

static inline size_t inst_step(const union forth_inst *inst)
{
    return (inst->callback == op_number || inst->callback == op_cache_load ||
            inst->callback == op_cache_save || inst->callback == op_cache_tee ||
            inst->callback == op_jump_if || inst->callback == op_jump ||
            inst->callback == op_call)
               ? 2
               : 1;
}

#undef EMIT
#define EMIT(arg) EMIT_GOTO(arg, oom)

static bool emit_slice(struct forth_ctx *ctx,
                       const struct forth_code *src,
                       size_t start,
                       size_t end)
{
    for (size_t k = start; k < end; k++)
        EMIT(.pc = forth_code_get_elem(src, k)->pc);
    return true;

oom:
    return false;
}

#define PEEPHOLE_FUSION_RULES                                                  \
    /* Strength reduction & instruction fusion (1-slot lookback) */            \
    FUSE_RULE(1, streq(b->name, "+") && is_op(ctx, &last[0], "*"),             \
              replace_op(ctx, &last[0], " fma", 0))                            \
    FUSE_RULE(1, streq(b->name, "-") && is_op(ctx, &last[0], "*"),             \
              replace_op(ctx, &last[0], " fms", 0))                            \
    FUSE_RULE(1, streq(b->name, "dup") && is_op(ctx, &last[0], "dup"),         \
              replace_op(ctx, &last[0], " dupdup", 0))                         \
    FUSE_RULE(1, streq(b->name, "swap") && is_op(ctx, &last[0], "-rot"),       \
              replace_op(ctx, &last[0], " -rotswap", 0))                       \
    FUSE_RULE(1, streq(b->name, "swap") && is_op(ctx, &last[0], ">="),         \
              replace_op(ctx, &last[0], " >=swap", 0))                         \
    FUSE_RULE(1, streq(b->name, "*") && is_op(ctx, &last[0], "dup"),           \
              replace_op(ctx, &last[0], " pow2", 0))                           \
    FUSE_RULE(1, streq(b->name, "min") && is_op(ctx, &last[0], "max"),         \
              replace_op(ctx, &last[0], " clamp", 0))                          \
    FUSE_RULE(1, streq(b->name, "max") && is_op(ctx, &last[0], "min"),         \
              replace_op(ctx, &last[0], " clamp", 0))                          \
    FUSE_RULE(1, streq(b->name, "*") && is_op(ctx, &last[0], "<"),             \
              replace_op(ctx, &last[0], " lt_mul", 0))                         \
    FUSE_RULE(1, streq(b->name, "*") && is_op(ctx, &last[0], ">"),             \
              replace_op(ctx, &last[0], " gt_mul", 0))                         \
    FUSE_RULE(1, streq(b->name, "*") && is_op(ctx, &last[0], "<="),            \
              replace_op(ctx, &last[0], " le_mul", 0))                         \
    FUSE_RULE(1, streq(b->name, "*") && is_op(ctx, &last[0], ">="),            \
              replace_op(ctx, &last[0], " ge_mul", 0))                         \
    FUSE_RULE(1, streq(b->name, "+") && is_op(ctx, &last[0], "negate"),        \
              replace_op(ctx, &last[0], "-", 0))                               \
    FUSE_RULE(1, streq(b->name, "-") && is_op(ctx, &last[0], "negate"),        \
              replace_op(ctx, &last[0], "+", 0))                               \
    FUSE_RULE(1, streq(b->name, "rot") && is_op(ctx, &last[0], "rot"),         \
              replace_op(ctx, &last[0], "-rot", 0))                            \
    FUSE_RULE(1, streq(b->name, "-rot") && is_op(ctx, &last[0], "-rot"),       \
              replace_op(ctx, &last[0], "rot", 0))                             \
    FUSE_RULE(1, streq(b->name, "not") && is_op(ctx, &last[0], "="),           \
              replace_op(ctx, &last[0], "<>", 0))                              \
    FUSE_RULE(1, streq(b->name, "not") && is_op(ctx, &last[0], "<>"),          \
              replace_op(ctx, &last[0], "=", 0))                               \
    FUSE_RULE(1, streq(b->name, "not") && is_op(ctx, &last[0], "<"),           \
              replace_op(ctx, &last[0], ">=", 0))                              \
    FUSE_RULE(1, streq(b->name, "not") && is_op(ctx, &last[0], ">"),           \
              replace_op(ctx, &last[0], "<=", 0))                              \
    FUSE_RULE(1, streq(b->name, "not") && is_op(ctx, &last[0], "<="),          \
              replace_op(ctx, &last[0], ">", 0))                               \
    FUSE_RULE(1, streq(b->name, "not") && is_op(ctx, &last[0], ">="),          \
              replace_op(ctx, &last[0], "<", 0))                               \
    /* Immediate-based fusion (2-slot lookback: [op_number, imm]) */           \
    FUSE_RULE(2, streq(b->name, "/") && is_imm(last, 2.0),                     \
              replace_op(ctx, &last[-1], " div2", 1))                          \
    FUSE_RULE(2, streq(b->name, "*") && is_imm(last, 2.0),                     \
              replace_op(ctx, &last[-1], " mult2", 1))                         \
    FUSE_RULE(2, streq(b->name, "*") && is_imm(last, 0.5),                     \
              replace_op(ctx, &last[-1], " div2", 1))                          \
    FUSE_RULE(2, streq(b->name, "/") && is_imm(last, 0.5),                     \
              replace_op(ctx, &last[-1], " mult2", 1))                         \
    FUSE_RULE(2, streq(b->name, "*") && is_imm(last, -1.0),                    \
              replace_op(ctx, &last[-1], "negate", 1))                         \
    FUSE_RULE(2, streq(b->name, "/") && is_imm(last, -1.0),                    \
              replace_op(ctx, &last[-1], "negate", 1))                         \
    FUSE_RULE(2, streq(b->name, "**") && is_imm(last, 2.0),                    \
              replace_op(ctx, &last[-1], " pow2", 1))                          \
    FUSE_RULE(2,                                                               \
              (streq(b->name, "**") || streq(b->name, "pow")) &&               \
                  is_imm(last, 3.0),                                           \
              replace_op(ctx, &last[-1], " pow3", 1))                          \
    FUSE_RULE(2,                                                               \
              (streq(b->name, "**") || streq(b->name, "pow")) &&               \
                  is_imm(last, 1.0),                                           \
              replace_op(ctx, &last[-1], "abs", 1))                            \
    FUSE_RULE(2,                                                               \
              (streq(b->name, "**") || streq(b->name, "pow")) &&               \
                  is_imm(last, 0.5),                                           \
              replace_op(ctx, &last[-1], "sqrt", 1))                           \
    FUSE_RULE(2, streq(b->name, " mult2") && last[-1].callback == op_number,   \
              ({ last[0].number *= 2.0; }))                                    \
    /* Immediate-based fusion (3-slot lookback) */                             \
    FUSE_RULE(3,                                                               \
              streq(b->name, "-") && is_imm(last, 1.0) &&                      \
                  is_op(ctx, &last[-2], " mult2"),                             \
              replace_op(ctx, &last[-2], " ndc", 2))                           \
    FUSE_RULE(3,                                                               \
              streq(b->name, "min") && last[-1].callback == op_number &&       \
                  is_op(ctx, &last[-2], "max"),                                \
              replace_op(ctx, &last[-2], " clamp", 0))                         \
    FUSE_RULE(3,                                                               \
              streq(b->name, "max") && last[-1].callback == op_number &&       \
                  is_op(ctx, &last[-2], "min"),                                \
              replace_op(ctx, &last[-2], " clamp", 0))                         \
    /* Immediate-based fusion (4-slot lookback) */                             \
    FUSE_RULE(4,                                                               \
              streq(b->name, " div2") && is_op(ctx, &last[0], "+") &&          \
                  is_imm(&last[-1], 1.0),                                      \
              replace_op(ctx, &last[-3], " invndc", 3))                        \
    FUSE_RULE(4,                                                               \
              streq(b->name, "sqrt") && is_op(ctx, &last[0], "+") &&           \
                  is_op(ctx, &last[-1], " pow2") &&                            \
                  is_op(ctx, &last[-3], " pow2"),                              \
              replace_op(ctx, &last[-3], " hypot", 3))                         \
    /* Immediate-based fusion (5-slot lookback) */                             \
    FUSE_RULE(5,                                                               \
              streq(b->name, "sqrt") && is_op(ctx, &last[0], "+") &&           \
                  is_op(ctx, &last[-1], " pow2") &&                            \
                  (last[-3].callback == op_number ||                           \
                   last[-3].callback == op_cache_load) &&                      \
                  is_op(ctx, &last[-4], " pow2"),                              \
              replace_op(ctx, &last[-4], " hypot", 4))

#define PEEPHOLE_FOLD1_RULES                                                   \
    FOLD1_RULE("sin", sin(x))                                                  \
    FOLD1_RULE("cos", cos(x))                                                  \
    FOLD1_RULE("tan", tan(x))                                                  \
    FOLD1_RULE("log", log(fabs(x)))                                            \
    FOLD1_RULE("exp", exp(x))                                                  \
    FOLD1_RULE("sqrt", sqrt(fabs(x)))                                          \
    FOLD1_RULE("floor", floor(x))                                              \
    FOLD1_RULE("ceil", ceil(x))                                                \
    FOLD1_RULE("abs", fabs(x))                                                 \
    FOLD1_RULE("negate", -x)                                                   \
    FOLD1_RULE("not", x != 0.0 ? 0.0 : 1.0)

#define PEEPHOLE_FOLD_RULES                                                    \
    FOLD_RULE("*", x * y)                                                      \
    FOLD_RULE("+", x + y)                                                      \
    FOLD_RULE("-", x - y)                                                      \
    FOLD_RULE("/", y == 0.0 ? 0.0 : x / y)                                     \
    FOLD_RULE("**", pow(fabs(x), y))                                           \
    FOLD_RULE("atan2", atan2(x, y))                                            \
    FOLD_RULE("max", fmax(x, y))                                               \
    FOLD_RULE("min", fmin(x, y))                                               \
    FOLD_RULE("mod", y == 0.0 ? 0.0 : x - y * floor(x / y))                    \
    FOLD_RULE("pow", pow(fabs(x), y))                                          \
    FOLD_RULE("=", x == y ? 1.0 : 0.0)                                         \
    FOLD_RULE("<>", x != y ? 1.0 : 0.0)                                        \
    FOLD_RULE("<", x < y ? 1.0 : 0.0)                                          \
    FOLD_RULE(">", x > y ? 1.0 : 0.0)                                          \
    FOLD_RULE("<=", x <= y ? 1.0 : 0.0)                                        \
    FOLD_RULE(">=", x >= y ? 1.0 : 0.0)                                        \
    FOLD_RULE("and", (x != 0.0 && y != 0.0) ? 1.0 : 0.0)                       \
    FOLD_RULE("or", (x != 0.0 || y != 0.0) ? 1.0 : 0.0)

#define PEEPHOLE_DROP_RULES                                                    \
    DROP_RULE(1, streq(b->name, "swap") && is_op(ctx, &last[0], "swap"), 1)    \
    DROP_RULE(1, streq(b->name, "swap") && is_op(ctx, &last[0], "dup"), 1)     \
    DROP_RULE(1, streq(b->name, "drop") && is_op(ctx, &last[0], "dup"), 1)     \
    DROP_RULE(1, streq(b->name, "drop") && is_op(ctx, &last[0], "over"), 1)    \
    DROP_RULE(1, streq(b->name, "negate") && is_op(ctx, &last[0], "negate"),   \
              1)                                                               \
    DROP_RULE(1, streq(b->name, "rot") && is_op(ctx, &last[0], "-rot"), 1)     \
    DROP_RULE(1, streq(b->name, "-rot") && is_op(ctx, &last[0], "rot"), 1)     \
    DROP_RULE(1, streq(b->name, "push") && is_op(ctx, &last[0], "pop"), 1)     \
    DROP_RULE(1, streq(b->name, "pop") && is_op(ctx, &last[0], "push"), 1)     \
    DROP_RULE(1, streq(b->name, ">r") && is_op(ctx, &last[0], "r>"), 1)        \
    DROP_RULE(1, streq(b->name, "r>") && is_op(ctx, &last[0], ">r"), 1)        \
    DROP_RULE(1, streq(b->name, " mult2") && is_op(ctx, &last[0], " div2"), 1) \
    DROP_RULE(1, streq(b->name, " div2") && is_op(ctx, &last[0], " mult2"), 1) \
    DROP_RULE(1, streq(b->name, "log") && is_op(ctx, &last[0], "exp"), 1)      \
    DROP_RULE(2, streq(b->name, "+") && is_imm(last, 0.0), 2)                  \
    DROP_RULE(2, streq(b->name, "-") && is_imm(last, 0.0), 2)                  \
    DROP_RULE(2, streq(b->name, "*") && is_imm(last, 1.0), 2)                  \
    DROP_RULE(2, streq(b->name, "/") && is_imm(last, 1.0), 2)                  \
    DROP_RULE(2, streq(b->name, "drop") && last[-1].callback == op_number, 2)  \
    DROP_RULE(1, streq(b->name, "abs") && is_op(ctx, &last[0], "abs"), 1)      \
    DROP_RULE(1, streq(b->name, "abs") && is_op(ctx, &last[0], "exp"), 1)      \
    DROP_RULE(1, streq(b->name, "abs") && is_op(ctx, &last[0], "sqrt"), 1)     \
    DROP_RULE(1, streq(b->name, "floor") && is_op(ctx, &last[0], "floor"), 1)  \
    DROP_RULE(1, streq(b->name, "ceil") && is_op(ctx, &last[0], "ceil"), 1)

static inline bool is_op(const struct forth_ctx *ctx,
                         const union forth_inst *inst,
                         const char *name)
{
    if (!inst->callback)
        return false;
    const struct forth_word *w = hash_find(ctx->words, name);
    assert(w && is_word_builtin(w));
    return inst->callback == w->builtin->callback;
}

static inline bool is_imm(const union forth_inst *last, double val)
{
    return last[-1].callback == op_number && last[0].number == val;
}

#define replace_op(ctx_, target_, new_name_, shrink_by_)                       \
    do {                                                                       \
        const struct forth_word *w_ = hash_find((ctx_)->words, (new_name_));   \
        assert(w_ && is_word_builtin(w_));                                     \
        (target_)->callback = w_->builtin->callback;                           \
        code->base.elements -= (shrink_by_);                                   \
    } while (0)

static bool try_peephole_rules(struct forth_ctx *ctx,
                               struct forth_code *code,
                               const bool *is_inst_start,
                               const struct forth_builtin *b)
{
    size_t len = forth_code_len(code);
    if (!len)
        return false;

    if (len >= 2 && is_inst_start[len - 2]) {
        union forth_inst *prev = forth_code_get_elem(code, len - 2);
        if (prev[0].callback == op_number) {
            double x = prev[1].number;
#define FOLD1_RULE(op_name_, expr_)                                            \
    if (streq(b->name, (op_name_))) {                                          \
        prev[1].number = (expr_);                                              \
        return true;                                                           \
    }
            PEEPHOLE_FOLD1_RULES
#undef FOLD1_RULE
        }
    }

    union forth_inst *last = forth_code_get_elem(code, len - 1);

    if (len >= 4 && is_inst_start[len - 4] && last[-1].callback == op_number &&
        last[-3].callback == op_number) {
        double x = last[-2].number;
        double y = last[0].number;

#define FOLD_RULE(op_name_, expr_)                                             \
    if (streq(b->name, (op_name_))) {                                          \
        last[-2].number = (expr_);                                             \
        code->base.elements -= 2;                                              \
        return true;                                                           \
    }
        PEEPHOLE_FOLD_RULES
#undef FOLD_RULE
    }

#define DROP_RULE(min_len_, cond_, shrink_by_)                                 \
    if (len >= (min_len_) && is_inst_start[len - (min_len_)] && (cond_)) {     \
        code->base.elements -= (shrink_by_);                                   \
        return true;                                                           \
    }
    PEEPHOLE_DROP_RULES
#undef DROP_RULE

#define FUSE_RULE(min_len_, cond_, action_)                                    \
    if (len >= (min_len_) && is_inst_start[len - (min_len_)] && (cond_)) {     \
        action_;                                                               \
        return true;                                                           \
    }
    PEEPHOLE_FUSION_RULES
#undef FUSE_RULE

    return false;
}

struct cse_span {
    size_t start;
    size_t end;
    size_t unique_len;
    uint64_t hash;
    bool pure;
    bool frame_only;
    bool row_only;
};

static uint64_t hash_inst_slice(const union forth_inst *inst, size_t count)
{
    return fnv1a_64(inst, count * sizeof(*inst));
}

static inline bool spans_equal(const struct forth_code *code,
                               const struct cse_span *a,
                               const struct cse_span *b)
{
    size_t len = a->end - a->start;
    return a->hash == b->hash && (b->end - b->start) == len &&
           !memcmp(forth_code_get_elem(code, a->start),
                   forth_code_get_elem(code, b->start),
                   len * sizeof(union forth_inst));
}

static bool is_pure_source(const struct forth_builtin *b)
{
    /* FIXME: Make "return b->flags & BUILTIN_PURE;" a thing */
    return streq(b->name, "x") || streq(b->name, "y") || streq(b->name, "t") ||
           streq(b->name, "dt") || streq(b->name, "mx") || streq(b->name, "my");
}

static bool is_expensive_math(const struct forth_builtin *b)
{
    /* FIXME: Make "return b->flags & BUILTIN_EXPENSIVE_MATH;" a thing */
    return streq(b->name, "sin") || streq(b->name, "cos") ||
           streq(b->name, "tan") || streq(b->name, "log") ||
           streq(b->name, "exp") || streq(b->name, "sqrt") ||
           streq(b->name, "pow") || streq(b->name, "**") ||
           streq(b->name, "atan2") || streq(b->name, " pow2") ||
           streq(b->name, " pow3") || streq(b->name, " hypot");
}

static bool is_pure_math_op(const struct forth_builtin *b)
{
    return b->r_pushes == 0 && b->r_pops == 0 && b->d_pushes == 1 &&
           b->d_pops >= 1 && !streq(b->name, "@") &&
           !streq(b->name, "button") && !streq(b->name, "bwsample");
}

static size_t collect_pure_spans(const struct forth_code *code,
                                 size_t start_pc,
                                 size_t end_pc,
                                 struct cse_span *out,
                                 size_t max_out)
{
    struct cse_span stk[32];
    size_t sp = 0, n_out = 0;
    int branch_depth = 0;

    for (size_t i = start_pc; i < end_pc;) {
        const union forth_inst *inst = forth_code_get_elem(code, i);
        if (inst->callback == op_number || inst->callback == op_cache_load) {
            if (sp < 32) {
                stk[sp++] = (struct cse_span){
                    i, i + 2, 2, hash_inst_slice(inst, 2), true, true, true};
            }

            i += 2;  /* inst_step(inst) is always 2 here */
            continue;
        }

        if (inst->callback == op_jump_if || inst->callback == op_jump ||
            inst->callback == op_nop || inst->callback == op_halt ||
            inst->callback == op_frame_halt || inst->callback == op_row_halt ||
            inst->callback == op_cache_save || inst->callback == op_cache_tee ||
            inst->callback == op_call || inst->callback == op_ret) {
            sp = 0;

            if (inst->callback == op_jump_if)
                branch_depth++;
            else if (inst->callback == op_nop && branch_depth > 0)
                branch_depth--;

            i += inst_step(inst);

            continue;
        }

        const struct forth_builtin *b =
            find_builtin_by_callback(inst->callback);
        if (b && is_pure_source(b)) {
            if (sp < 32) {
                bool f_only = streq(b->name, "t") || streq(b->name, "dt");
                bool r_only = f_only || streq(b->name, "y");

                stk[sp++] = (struct cse_span){
                    i,    i + 1,  1,     hash_inst_slice(inst, 1),
                    true, f_only, r_only};
            }
        } else if (b && is_pure_math_op(b) && sp >= (size_t)b->d_pops) {
            size_t base = sp - (size_t)b->d_pops;
            size_t min_s = stk[base].start, max_e = stk[base].end, ulen = 0;
            bool ok = true, f_only = true, r_only = true;

            for (size_t k = base; k < sp; k++) {
                if (!stk[k].pure)
                    ok = false;
                if (!stk[k].frame_only)
                    f_only = false;
                if (!stk[k].row_only)
                    r_only = false;
                if (stk[k].start < min_s)
                    min_s = stk[k].start;
                if (stk[k].end > max_e)
                    max_e = stk[k].end;
                ulen += stk[k].unique_len;
            }

            /* Contiguous iff max_e == i (right before this op) and all bytes
             * accounted for */
            ok = ok && (max_e == i) && (ulen == (i - min_s));
            struct cse_span merged = {min_s, i + 1,  ulen + 1, 0,
                                      ok,    f_only, r_only};
            if (ok) {
                merged.hash =
                    hash_inst_slice(forth_code_get_elem(code, merged.start),
                                    merged.end - merged.start);
                size_t min_len =
                    ((f_only || r_only) && is_expensive_math(b)) ? 2 : 3;
                if (branch_depth == 0 && merged.unique_len >= min_len &&
                    n_out < max_out)
                    out[n_out++] = merged;
            }

            sp = base;
            stk[sp++] = merged;
        } else if (b && streq(b->name, "swap") && sp >= 2) {
            struct cse_span tmp = stk[sp - 1];

            stk[sp - 1] = stk[sp - 2];
            stk[sp - 2] = tmp;
            stk[sp - 1].unique_len += 1; /* account for 'swap' instruction */
        } else if (b && streq(b->name, "rot") && sp >= 3) {
            struct cse_span top = stk[sp - 1];

            stk[sp - 1] = stk[sp - 3];
            stk[sp - 3] = stk[sp - 2];
            stk[sp - 2] = top;
            stk[sp - 1].unique_len += 1;
        } else if (b && streq(b->name, "-rot") && sp >= 3) {
            struct cse_span top = stk[sp - 1];

            stk[sp - 1] = stk[sp - 2];
            stk[sp - 2] = stk[sp - 3];
            stk[sp - 3] = top;
            stk[sp - 1].unique_len += 1;
        } else if (b && streq(b->name, "dup") && sp >= 1 && sp < 32) {
            stk[sp] = (struct cse_span){
                stk[sp - 1].start,   i + 1, 1, 0, true, stk[sp - 1].frame_only,
                stk[sp - 1].row_only};
            sp++;
        } else if (b && streq(b->name, "over") && sp >= 2 && sp < 32) {
            stk[sp] = (struct cse_span){
                stk[sp - 2].start,   i + 1, 1, 0, true, stk[sp - 2].frame_only,
                stk[sp - 2].row_only};
            sp++;
        } else {
            sp = 0;
        }

        i++;
    }

    return n_out;
}

static void update_entry_pcs(struct forth_ctx *ctx)
{
    const struct forth_code *code = &ctx->main->code;
    size_t len = forth_code_len(code);

    ctx->row_entry_pc = 0;
    ctx->pixel_entry_pc = 0;

    for (size_t pc = 0; pc < len;) {
        const union forth_inst *inst = forth_code_get_elem(code, pc);

        if (inst->callback == op_frame_halt)
            ctx->row_entry_pc = ctx->pixel_entry_pc = pc + 1;
        else if (inst->callback == op_row_halt)
            ctx->pixel_entry_pc = pc + 1;

        pc += inst_step(inst);
    }
}

static bool
apply_cse_hoist(struct forth_ctx *ctx,
                size_t scan_start,
                size_t base_slot,
                const struct cse_span *spans,
                size_t n_spans,
                const size_t *chosen,
                size_t n_chosen,
                const int *slot_of,
                int halt_mode) /* 0: none, 1: frame_halt, 2: row_halt */
{
    struct forth_code *code = &ctx->main->code;
    struct forth_code orig_code = *code;
    forth_code_init(code);

    if (!emit_slice(ctx, &orig_code, 0, scan_start))
        goto oom;

    for (size_t c = 0; c < n_chosen; c++) {
        if (!emit_slice(ctx, &orig_code, spans[chosen[c]].start,
                        spans[chosen[c]].end))
            goto oom;

        EMIT(.callback = op_cache_save);
        EMIT(.pc = base_slot + c);
    }

    if (halt_mode) {
        EMIT(.callback = (halt_mode == 2) ? op_row_halt : op_frame_halt);
    }

    for (size_t pc = scan_start; pc < forth_code_len(&orig_code);) {
        int hit = -1;

        for (size_t i = 0; i < n_spans; i++) {
            if (slot_of[i] >= 0 && spans[i].start == pc) {
                hit = (int)i;
                break;
            }
        }

        if (hit >= 0) {
            EMIT(.callback = op_cache_load);
            EMIT(.pc = base_slot + (size_t)slot_of[hit]);
            pc = spans[hit].end;
        } else {
            EMIT(.pc = forth_code_get_elem(&orig_code, pc++)->pc);
        }
    }

    forth_code_reset(&orig_code);
    update_entry_pcs(ctx);
    return true;

oom:
    forth_code_reset(&orig_code);
    return false;
}

static bool hoist_invariants(struct forth_ctx *ctx, bool row_pass)
{
    struct cse_span spans[256];
    struct forth_code *code = &ctx->main->code;
    size_t scan_start = row_pass ? ctx->row_entry_pc : 0;
    size_t base_slot = 0;

    for (size_t pc = 0; pc < scan_start;) {
        const union forth_inst *inst = forth_code_get_elem(code, pc);
        if (inst->callback == op_cache_save || inst->callback == op_cache_tee)
            base_slot++;
        pc += inst_step(inst);
    }

    size_t n = collect_pure_spans(code, scan_start, forth_code_len(code), spans,
                                  N_ELEMENTS(spans));
    size_t chosen[32], n_chosen = 0;
    int slot_of[256];

    for (size_t i = 0; i < n; i++) {
        slot_of[i] = -1;
        bool match = row_pass ? spans[i].row_only : spans[i].frame_only;

        if (!match)
            continue;

        bool enclosed = false;
        for (size_t j = 0; j < n && !enclosed; j++) {
            bool j_match = row_pass ? spans[j].row_only : spans[j].frame_only;
            if (i != j && j_match && spans[j].start <= spans[i].start &&
                spans[j].end >= spans[i].end)
                enclosed = true;
        }

        if (enclosed)
            continue;

        for (size_t c = 0; c < n_chosen; c++) {
            if (spans_equal(code, &spans[chosen[c]], &spans[i])) {
                slot_of[i] = (int)c;
                break;
            }
        }

        if (slot_of[i] < 0 && base_slot + n_chosen < 32) {
            slot_of[i] = (int)n_chosen;
            chosen[n_chosen++] = i;
        }
    }

    if (!n_chosen)
        return false;

    return apply_cse_hoist(ctx, scan_start, base_slot, spans, n, chosen,
                           n_chosen, slot_of, row_pass ? 2 : 1);
}

static bool outline_common_subexprs(struct forth_ctx *ctx, bool row_pass)
{
    struct cse_span spans[256];
    struct forth_code *code = &ctx->main->code;
    size_t scan_start = row_pass ? ctx->row_entry_pc : ctx->pixel_entry_pc;
    size_t scan_end = row_pass ? ctx->pixel_entry_pc : forth_code_len(code);
    size_t n = collect_pure_spans(code, scan_start, scan_end, spans,
                                  N_ELEMENTS(spans));

    if (n < 2)
        return false;

    size_t base_slot = 0;
    for (size_t i = 0; i < forth_code_len(code);) {
        const union forth_inst *inst = forth_code_get_elem(code, i);
        if (inst->callback == op_cache_save || inst->callback == op_cache_tee)
            base_slot++;
        i += inst_step(inst);
    }

    int slot_for_span[256];
    for (size_t i = 0; i < n; i++)
        slot_for_span[i] = -1;

    size_t rep_idx[32], n_slots = 0;
    while (base_slot + n_slots < 32) {
        size_t best = n, best_len = 0;

        for (size_t i = 0; i < n; i++) {
            size_t slen = spans[i].end - spans[i].start;

            if (slot_for_span[i] != -1 || slen <= best_len)
                continue;

            size_t matches = 0;
            for (size_t j = 0; j < n; j++) {
                if (slot_for_span[j] == -1 &&
                    spans_equal(code, &spans[i], &spans[j])) {
                    bool overlap = false;

                    for (size_t k = 0; k < n && !overlap; k++) {
                        if (slot_for_span[k] >= 0 &&
                            !(spans[j].end <= spans[k].start ||
                              spans[j].start >= spans[k].end)) {
                            overlap = true;
                        }
                    }

                    if (!overlap)
                        matches++;
                }
            }
            if (matches >= 2) {
                best = i;
                best_len = slen;
            }
        }
        if (best == n)
            break;

        rep_idx[n_slots] = best;
        for (size_t j = 0; j < n; j++) {
            if (slot_for_span[j] == -1 &&
                spans_equal(code, &spans[best], &spans[j])) {
                /* Exclude spans overlapping already-chosen occurrences */
                bool overlap = false;

                for (size_t k = 0; k < n && !overlap; k++) {
                    if (slot_for_span[k] >= 0 &&
                        !(spans[j].end <= spans[k].start ||
                          spans[j].start >= spans[k].end)) {
                        overlap = true;
                    }
                }

                slot_for_span[j] = overlap ? -2 : (int)n_slots;
            }
        }
        n_slots++;
    }

    if (!n_slots)
        return false;

    return apply_cse_hoist(ctx, scan_start, base_slot, spans, n, rep_idx,
                           n_slots, slot_for_span, 0);
}

static bool eliminate_dead_cache_stores(struct forth_ctx *ctx)
{
    struct forth_code *code = &ctx->main->code;
    size_t len = forth_code_len(code);
    bool used[32] = {false};
    bool has_saves = false;

    for (size_t i = 0; i < len;) {
        const union forth_inst *inst = forth_code_get_elem(code, i);

        if (inst->callback == op_cache_load) {
            used[inst[1].pc] = true;
            i += 2;
        } else if (inst->callback == op_cache_save ||
                   inst->callback == op_cache_tee) {
            has_saves = true;
            i += 2;
        } else {
            i += inst_step(inst);
        }
    }
    if (!has_saves)
        return false;

    struct forth_code orig_code = *code;
    forth_code_init(code);
    bool modified = false;
    size_t slice_start = ctx->pixel_entry_pc, i = ctx->pixel_entry_pc;

    if (!emit_slice(ctx, &orig_code, 0, ctx->pixel_entry_pc))
        goto oom;

    while (i < len) {
        const union forth_inst *inst = forth_code_get_elem(&orig_code, i);
        if (inst->callback == op_jump_if || inst->callback == op_jump ||
            inst->callback == op_nop || inst->callback == op_halt) {
            break;
        }

        if (inst->callback == op_cache_tee) {
            size_t slot = inst[1].pc;

            if (!emit_slice(ctx, &orig_code, slice_start, i))
                goto oom;
            if (!used[slot])
                modified = true;
            else if (!emit_slice(ctx, &orig_code, i, i + 2))
                goto oom;

            i += 2;
            slice_start = i;

            continue;
        }

        if (inst->callback == op_cache_save) {
            size_t slot = inst[1].pc;

            if (!used[slot])
                modified = true;
            else if (!emit_slice(ctx, &orig_code, slice_start, i + 2))
                goto oom;

            i += 2;
            slice_start = i;

            continue;
        }

        i += inst_step(inst);
    }

    if (!emit_slice(ctx, &orig_code, slice_start, len))
        goto oom;

    forth_code_reset(&orig_code);
    return modified;

oom:
    forth_code_reset(&orig_code);
    return false;
}

static bool is_outlinable_inst(const union forth_inst *inst)
{
    if (inst->callback == op_number || inst->callback == op_cache_load)
        return true;

    if (inst->callback == op_jump_if || inst->callback == op_jump ||
        inst->callback == op_nop || inst->callback == op_halt ||
        inst->callback == op_cache_save || inst->callback == op_call ||
        inst->callback == op_ret)
        return false;

    const struct forth_builtin *b = find_builtin_by_callback(inst->callback);
    return b && b->r_pushes == 0 && b->r_pops == 0;
}

static bool outline_subroutines(struct forth_ctx *ctx)
{
    struct forth_code *code = &ctx->main->code;
    size_t existing_subs = 0;

    for (size_t pc = 0; pc < forth_code_len(code);) {
        const union forth_inst *inst = forth_code_get_elem(code, pc);

        if (inst->callback == op_ret)
            existing_subs++;
        pc += inst_step(inst);
    }

    if (existing_subs >= 15)
        return false;

    size_t halt_pc = 0;
    while (halt_pc < forth_code_len(code) &&
           forth_code_get_elem(code, halt_pc)->callback != op_halt) {
        halt_pc++;
    }

    /* Build instruction-boundary offsets so we never split an immediate */
    size_t bounds[512], n_bounds = 0;
    bool ok_bound[512];

    for (size_t pc = ctx->pixel_entry_pc; pc <= halt_pc && n_bounds < 512;) {
        bounds[n_bounds] = pc;

        if (pc == halt_pc) {
            ok_bound[n_bounds++] = false;
            break;
        }

        const union forth_inst *inst = forth_code_get_elem(code, pc);
        ok_bound[n_bounds++] = is_outlinable_inst(inst);
        pc += inst_step(inst);
    }

    size_t best_s = 0, best_e = 0, best_gain = 0;
    for (size_t i = 0; i < n_bounds; i++) {
        if (!ok_bound[i] || i + 2 >= n_bounds || !ok_bound[i + 1] ||
            !ok_bound[i + 2]) {
            continue;
        }

        for (size_t j = i + 3; j < n_bounds && ok_bound[j - 1]; j++) {
            size_t slen = bounds[j] - bounds[i];

            if (slen < 5)
                continue;

            uint64_t h =
                hash_inst_slice(forth_code_get_elem(code, bounds[i]), slen);
            size_t count = 1, last_end = bounds[j];
            for (size_t k = i + 1; k < n_bounds; k++) {
                if (bounds[k] < last_end || !ok_bound[k])
                    continue;

                size_t end_pc = bounds[k] + slen;
                if (end_pc > halt_pc)
                    break;

                if (hash_inst_slice(forth_code_get_elem(code, bounds[k]),
                                    slen) == h &&
                    !memcmp(forth_code_get_elem(code, bounds[i]),
                            forth_code_get_elem(code, bounds[k]),
                            slen * sizeof(union forth_inst))) {
                    count++;
                    last_end = end_pc;
                }
            }
            /* Net slots saved: count * slen - (count * 2 [calls] + slen + 1
             * [ret]) */
            if (count >= 2 && count * slen > count * 2 + slen + 1) {
                size_t gain = count * slen - (count * 2 + slen + 1);

                if (gain > best_gain) {
                    best_gain = gain;
                    best_s = bounds[i];
                    best_e = bounds[j];
                }
            }
        }
    }

    if (!best_gain)
        return false;

    size_t slen = best_e - best_s;
    size_t orig_len = forth_code_len(code);
    size_t *pc_map = calloc(orig_len + 1, sizeof(*pc_map));
    if (UNLIKELY(!pc_map))
        return false;

    struct forth_code orig_code = *code;
    forth_code_init(code);

    /* Emit main body with op_call placeholders (pc patched once sub_start is
     * known) */
    size_t call_sites[64], n_calls = 0;
    size_t old_call_sites[64], old_call_targets[64], n_old_calls = 0;

    for (size_t pc = 0; pc < ctx->pixel_entry_pc; pc++)
        pc_map[pc] = pc;

    if (!emit_slice(ctx, &orig_code, 0, ctx->pixel_entry_pc))
        goto oom;

    for (size_t pc = ctx->pixel_entry_pc; pc < halt_pc;) {
        const union forth_inst *inst = forth_code_get_elem(&orig_code, pc);
        size_t step = inst_step(inst);

        pc_map[pc] = forth_code_len(code);

        if (pc + slen <= halt_pc && n_calls < 64 && is_outlinable_inst(inst) &&
            !memcmp(forth_code_get_elem(&orig_code, best_s), inst,
                    slen * sizeof(union forth_inst))) {
            call_sites[n_calls++] = EMIT(.callback = op_call);
            EMIT(.pc = 0);
            pc += slen;
        } else {
            if (inst->callback == op_call) {
                if (UNLIKELY(n_old_calls >= N_ELEMENTS(old_call_sites)))
                    goto oom;
                old_call_sites[n_old_calls] = forth_code_len(code);
                old_call_targets[n_old_calls] = pc + inst[1].pc;
                n_old_calls++;
            }

            if (!emit_slice(ctx, &orig_code, pc, pc + step))
                goto oom;

            pc += step;
        }
    }
    /* Copy op_halt and any previously outlined subroutines */
    for (size_t pc = halt_pc; pc < orig_len; pc++) {
        pc_map[pc] = forth_code_len(code);
        EMIT(.pc = forth_code_get_elem(&orig_code, pc)->pc);
    }

    /* Append new subroutine + op_ret at the end, then patch relative call
     * offsets */
    size_t sub_start = forth_code_len(code);
    if (!emit_slice(ctx, &orig_code, best_s, best_e))
        goto oom;
    EMIT(.callback = op_ret);

    for (size_t c = 0; c < n_old_calls; c++) {
        forth_code_get_elem(code, old_call_sites[c] + 1)->pc =
            pc_map[old_call_targets[c]] - old_call_sites[c];
    }

    for (size_t c = 0; c < n_calls; c++) {
        forth_code_get_elem(code, call_sites[c] + 1)->pc =
            sub_start - call_sites[c];
    }

    free(pc_map);
    forth_code_reset(&orig_code);

    return true;

oom:
    forth_code_reset(code);
    *code = orig_code;
    free(pc_map);

    return false;
}

static bool peephole(struct forth_ctx *ctx)
{
    struct forth_code *code = &ctx->defining_word->code;
    struct forth_code orig_code = *code;
    union forth_inst *inst;
    bool modified = false;
    size_t jump_stack[64];
    size_t *j = jump_stack;
    size_t call_orig_pc[64], call_new_pc[64], n_calls = 0;
    size_t orig_len = forth_code_len(&orig_code);
    size_t *pc_map = calloc(orig_len, sizeof(*pc_map));
    bool *is_inst_start = calloc(orig_len, sizeof(*is_inst_start));

    if (UNLIKELY(!pc_map || !is_inst_start)) {
        free(pc_map);
        free(is_inst_start);
        return false;
    }

    forth_code_init(code);

    LWAN_ARRAY_FOREACH (&orig_code, inst) {
        pc_map[forth_code_get_elem_index(&orig_code, inst)] = forth_code_len(code);
        const struct forth_builtin *b =
            find_builtin_by_callback(inst->callback);
        if (b) {
            if (try_peephole_rules(ctx, code, is_inst_start, b)) {
                modified = true;
                continue;
            }
        } else if (inst->callback == op_cache_load &&
                   forth_code_len(code) >= 2) {
            union forth_inst *prev =
                forth_code_get_elem(code, forth_code_len(code) - 2);

            if (prev[0].callback == op_cache_save && prev[1].pc == inst[1].pc) {
                prev[0].callback = op_cache_tee;
                inst++;
                modified = true;
                continue;
            }

            if (prev[0].callback == op_cache_load && prev[1].pc == inst[1].pc) {
                const struct forth_word *dup_w = hash_find(ctx->words, "dup");
                assert(dup_w && is_word_builtin(dup_w));
                size_t dup_pc = EMIT(.callback = dup_w->builtin->callback);
                is_inst_start[dup_pc] = true;
                inst++;
                modified = true;
                continue;
            }
        }

        size_t emitted_pc = EMIT(.pc = inst->pc);
        is_inst_start[emitted_pc] = true;
        pc_map[forth_code_get_elem_index(&orig_code, inst)] = emitted_pc;

        bool has_imm = false;
        if (inst->callback == op_jump_if) {
            JS_PUSH(forth_code_len(code));
            has_imm = true;
        } else if (inst->callback == op_jump) {
            union forth_inst *if_inst = forth_code_get_elem(code, JS_POP());

            if_inst->pc = (forth_code_len(code) + 1) -
                          (forth_code_get_elem_index(code, if_inst) - 1);
            JS_PUSH(forth_code_len(code));
            has_imm = true;
        } else if (inst->callback == op_nop) {
            union forth_inst *else_inst = forth_code_get_elem(code, JS_POP());

            else_inst->pc = forth_code_len(code) -
                            forth_code_get_elem_index(code, else_inst) + 1;
        } else if (inst->callback == op_call) {
            if (UNLIKELY(n_calls >= N_ELEMENTS(call_orig_pc)))
                goto oom;
            call_orig_pc[n_calls] =
                forth_code_get_elem_index(&orig_code, inst) + inst[1].pc;
            call_new_pc[n_calls] = emitted_pc;
            n_calls++;
            has_imm = true;
        } else if (inst->callback == op_number ||
                   inst->callback == op_cache_save ||
                   inst->callback == op_cache_load ||
                   inst->callback == op_cache_tee) {
            has_imm = true;
        }

        if (has_imm) {
            inst++;
            size_t imm_pc = EMIT(.pc = inst->pc);
            is_inst_start[imm_pc] = false;
        }
    }

    for (size_t c = 0; c < n_calls; c++) {
        size_t new_target = pc_map[call_orig_pc[c]];

        forth_code_get_elem(code, call_new_pc[c] + 1)->pc =
            new_target - call_new_pc[c];
    }

    free(is_inst_start);
    free(pc_map);
    forth_code_reset(&orig_code);

    if (ctx->defining_word == ctx->main)
        update_entry_pcs(ctx);

    return modified;

oom:
    forth_code_reset(code);
    *code = orig_code;
    free(is_inst_start);
    free(pc_map);
    return false;
}

#undef EMIT
#define EMIT(arg)                                                              \
    ({                                                                         \
        __label__ oom;                                                         \
        size_t idx_ = EMIT_GOTO(arg, oom);                                     \
        if (0) {                                                               \
        oom:                                                                   \
            return 0;                                                          \
        }                                                                      \
        idx_;                                                                  \
    })

static const char *found_word(struct forth_ctx *ctx,
                              const char *code,
                              const char *word,
                              size_t word_len)
{
    if (UNLIKELY(word_len > MAX_WORD_LEN)) {
        lwan_log_error("Word too long: %zu characters, expecting at most 64",
                       word_len);
        return NULL;
    }

    const char *word_copy = strndupa(word, word_len);

    double number;
    if (parse_number(word_copy, &number)) {
        if (UNLIKELY(!ctx->defining_word)) {
            lwan_log_error("Can't redefine number %lf", number);
            return NULL;
        }

        EMIT(.callback = op_number);
        EMIT(.number = number);

        return code;
    }

    struct forth_word *w = hash_find(ctx->words, word_copy);
    if (ctx->defining_word) {
        if (UNLIKELY(!w)) {
            lwan_log_error("Undefined word: \"%.*s\"", (int)word_len, word);
            return NULL;
        }

        if (is_word_builtin(w)) {
            if (is_word_compiler(w))
                return w->builtin->callback_compiler(ctx, code);

            EMIT(.callback = w->builtin->callback);
        } else {
            EMIT(.callback = op_eval_code);
            EMIT(.code = &w->code);
        }

        return code;
    }

    if (UNLIKELY(w != NULL)) {
        lwan_log_error("Can't redefine %sword \"%.*s\"",
                       is_word_builtin(w) ? "built-in " : "", (int)word_len,
                       word);
        return NULL;
    }

    w = new_user_word(ctx, word_copy);
    if (UNLIKELY(!w)) {
        lwan_log_error("Can't create new word");
        return NULL;
    }

    ctx->defining_word = w;
    return code;
}

static bool inline_calls_code(struct forth_ctx *ctx,
                              const struct forth_code *orig_code,
                              int nested)
{
    const union forth_inst *inst;
    size_t jump_stack[64];
    size_t *j = jump_stack;

    if (!nested) {
        lwan_log_error("Recursion limit reached while inlining");
        return false;
    }

    LWAN_ARRAY_FOREACH (orig_code, inst) {
        if (inst->callback == op_eval_code) {
            inst++;
            if (!inline_calls_code(ctx, inst->code, nested - 1))
                return false;
        } else {
            struct forth_code *code = &ctx->defining_word->code;
            EMIT(.pc = inst->pc);

            bool has_imm = false;
            if (inst->callback == op_jump_if) {
                JS_PUSH(forth_code_len(code));
                has_imm = true;
            } else if (inst->callback == op_jump) {
                union forth_inst *if_inst = forth_code_get_elem(code, JS_POP());

                if_inst->pc = (forth_code_len(code) + 1) -
                              (forth_code_get_elem_index(code, if_inst) - 1);

                JS_PUSH(forth_code_len(code));
                has_imm = true;
            } else if (inst->callback == op_nop) {
                union forth_inst *else_inst =
                    forth_code_get_elem(code, JS_POP());

                else_inst->pc = forth_code_len(code) -
                                forth_code_get_elem_index(code, else_inst) + 1;
            } else if (inst->callback == op_number) {
                has_imm = true;
            }

            if (has_imm) {
                inst++;
                EMIT(.pc = inst->pc);
            }
        }
    }

    return true;
}

static bool inline_calls(struct forth_ctx *ctx)
{
    struct forth_code orig_code = ctx->main->code;

    forth_code_init(&ctx->main->code);
    bool ok = inline_calls_code(ctx, &orig_code, 100);
    forth_code_reset(&orig_code);

    return ok;
}

bool forth_parse_string(struct forth_ctx *ctx, const char *code)
{
    assert(ctx);

    ctx->j = ctx->j_stack;
    ctx->row_entry_pc = 0;
    ctx->pixel_entry_pc = 0;

    while (*code) {
        while (isspace(*code))
            code++;

        const char *word_ptr = code;

        while (true) {
            if (*code == '\0') {
                if (word_ptr == code)
                    goto finish;
                break;
            }
            if (isspace(*code))
                break;
            if (!isprint(*code))
                return false;
            code++;
        }

        code = found_word(ctx, code, word_ptr, (size_t)(code - word_ptr));
        if (!code)
            return false;

        if (*code == '\0')
            break;

        code++;
    }

finish:
    if (is_inside_word_def(ctx)) {
        lwan_log_error("Word definition not finished");
        return false;
    }

    EMIT(.callback = op_halt);

    if (!inline_calls(ctx))
        return false;

    if (!check_stack_effects(ctx, ctx->main))
        return false;

    while (peephole(ctx))
        ;

    if (hoist_invariants(ctx, false)) {
        while (peephole(ctx))
            ;
    }
    if (hoist_invariants(ctx, true)) {
        while (peephole(ctx))
            ;
    }

    while (outline_common_subexprs(ctx, true)) {
        while (peephole(ctx))
            ;
    }
    while (outline_common_subexprs(ctx, false)) {
        while (peephole(ctx))
            ;
    }

    while (eliminate_dead_cache_stores(ctx))
        ;
    while (peephole(ctx))
        ;

    while (outline_subroutines(ctx)) {
        while (peephole(ctx))
            ;
    }

#if defined(DUMP_CODE)
    dump_code(&ctx->main->code);
#endif
    assert(check_stack_effects(ctx, ctx->main));

    return true;
}

#define BUILTIN_DETAIL(name_, id_, struct_id_, d_pushes_, d_pops_, r_pushes_,  \
                       r_pops_)                                                \
    static void id_(union forth_inst *inst, double *d_stack,                   \
                    struct forth_vars *vars);                                  \
    static const struct forth_builtin __attribute__((used))                    \
    __attribute__((section(LWAN_SECTION_NAME(forth_builtin))))                 \
    __attribute__((aligned(8))) struct_id_ = {                                 \
        .name = name_,                                                         \
        .callback = id_,                                                       \
        .d_pushes = d_pushes_,                                                 \
        .d_pops = d_pops_,                                                     \
        .r_pushes = r_pushes_,                                                 \
        .r_pops = r_pops_,                                                     \
    };                                                                         \
    static void id_(union forth_inst *inst, double *d_stack,                   \
                    struct forth_vars *vars)

#define BUILTIN_COMPILER_DETAIL(name_, id_, struct_id_)                        \
    static const char *id_(struct forth_ctx *, const char *);                  \
    static const struct forth_builtin __attribute__((used))                    \
    __attribute__((section(LWAN_SECTION_NAME(forth_compiler_builtin))))        \
    __attribute__((aligned(8))) struct_id_ = {                                 \
        .name = name_,                                                         \
        .callback_compiler = id_,                                              \
    };                                                                         \
    static const char *id_(struct forth_ctx *ctx __attribute__((unused)),      \
                           const char *code)

#define BUILTIN(name_, d_pushes_, d_pops_)                                     \
    BUILTIN_DETAIL(name_, LWAN_TMP_ID, LWAN_TMP_ID, d_pushes_, d_pops_, 0, 0)
#define BUILTIN_R(name_, d_pushes_, d_pops_, r_pushes_, r_pops_)               \
    BUILTIN_DETAIL(name_, LWAN_TMP_ID, LWAN_TMP_ID, d_pushes_, d_pops_,        \
                   r_pushes_, r_pops_)

#define BUILTIN_COMPILER(name_)                                                \
    BUILTIN_COMPILER_DETAIL(name_, LWAN_TMP_ID, LWAN_TMP_ID)

BUILTIN_COMPILER("\\")
{
    code = strchr(code, '\n');
    return code ? code + 1 : NULL;
}

BUILTIN_COMPILER("(")
{
    code = strchr(code, ')');
    return code ? code + 1 : NULL;
}

BUILTIN_COMPILER(":")
{
    if (UNLIKELY(is_inside_word_def(ctx))) {
        lwan_log_error("Already defining word");
        return NULL;
    }

    ctx->defining_word = NULL;
    return code;
}

BUILTIN_COMPILER(";")
{
    if (ctx->j != ctx->j_stack) {
        lwan_log_error("Unmatched if/then/else");
        return NULL;
    }

    if (UNLIKELY(!is_inside_word_def(ctx))) {
        lwan_log_error("Ending word without defining one");
        return NULL;
    }

    ctx->defining_word = ctx->main;
    return code;
}

BUILTIN_COMPILER("if")
{
    if ((size_t)(ctx->j - ctx->j_stack) >= N_ELEMENTS(ctx->j_stack)) {
        lwan_log_error("Too many nested 'if' words");
        return NULL;
    }

    EMIT(.callback = op_jump_if);
    *ctx->j++ = EMIT(.pc = 0);
    return code;
}

static const char *
builtin_else_then(struct forth_ctx *ctx, const char *code, bool is_then)
{
    if (ctx->j == ctx->j_stack) {
        lwan_log_error("'%s' before 'if'", is_then ? "then" : "else");
        return NULL;
    }

    union forth_inst *prev_pc_imm =
        forth_code_get_elem(&ctx->defining_word->code, *--ctx->j);

    if (is_then) {
        EMIT(.callback = op_nop);
    } else {
        EMIT(.callback = op_jump);

        if ((size_t)(ctx->j - ctx->j_stack) >= N_ELEMENTS(ctx->j_stack)) {
            lwan_log_error("Else is too deep");
            return NULL;
        }

        *ctx->j++ = EMIT(.pc = 0);
    }

    prev_pc_imm->pc = forth_code_len(&ctx->defining_word->code);

    return code;
}

BUILTIN_COMPILER("else") { return builtin_else_then(ctx, code, false); }
BUILTIN_COMPILER("then") { return builtin_else_then(ctx, code, true); }

#define PUSH_D(value_)                                                         \
    ({                                                                         \
        *d_stack = (value_);                                                   \
        d_stack++;                                                             \
    })
#define PUSH_R(value_)                                                         \
    ({                                                                         \
        *vars->r_stack = (value_);                                             \
        vars->r_stack++;                                                       \
    })
#define DROP_D() ({ d_stack--; })
#define DROP_R() ({ vars->r_stack--; })
#define POP_D()                                                                \
    ({                                                                         \
        DROP_D();                                                              \
        *d_stack;                                                              \
    })
#define POP_R()                                                                \
    ({                                                                         \
        DROP_R();                                                              \
        *vars->r_stack;                                                        \
    })

#define NEXT() TAIL_CALL inst[1].callback(&inst[1], d_stack, vars)

BUILTIN("x", 1, 0)
{
    PUSH_D(vars->x);
    NEXT();
}
BUILTIN("y", 1, 0)
{
    PUSH_D(vars->y);
    NEXT();
}
BUILTIN("t", 1, 0)
{
    PUSH_D(vars->t);
    NEXT();
}
BUILTIN("dt", 1, 0)
{
    PUSH_D(vars->dt);
    NEXT();
}

BUILTIN("mx", 1, 0)
{
    /* stub */
    PUSH_D(0.0);
    NEXT();
}

BUILTIN("my", 1, 0)
{
    /* stub */
    PUSH_D(0.0);
    NEXT();
}

BUILTIN("button", 1, 1)
{
    /* stub */
    DROP_D();
    PUSH_D(0.0);
    NEXT();
}

BUILTIN("buttons", 1, 0)
{
    /* stub */
    PUSH_D(0.0);
    NEXT();
}

BUILTIN("audio", 0, 1)
{
    /* stub */
    DROP_D();
    NEXT();
}

BUILTIN("sample", 3, 2)
{
    /* stub */
    DROP_D();
    DROP_D();
    PUSH_D(0);
    PUSH_D(0);
    PUSH_D(0);
    NEXT();
}

BUILTIN("bwsample", 1, 2)
{
    /* stub */
    DROP_D();
    DROP_D();
    PUSH_D(0);
    NEXT();
}

BUILTIN_R("push", 0, 1, 1, 0)
{
    PUSH_R(POP_D());
    NEXT();
}

BUILTIN_R("pop", 1, 0, 0, 1)
{
    PUSH_D(POP_R());
    NEXT();
}

BUILTIN_R(">r", 0, 1, 1, 0)
{
    PUSH_R(POP_D());
    NEXT();
}

BUILTIN_R("r>", 1, 0, 0, 1)
{
    PUSH_D(POP_R());
    NEXT();
}

BUILTIN_R("r@", 1, 0, 1, 1)
{
    double v = POP_R();
    PUSH_R(v);
    PUSH_D(v);
    NEXT();
}

BUILTIN("@", 1, 1)
{
    uint32_t slot = (uint32_t)POP_D();
    PUSH_D(vars->memory[slot % (uint32_t)N_ELEMENTS(vars->memory)]);
    NEXT();
}

BUILTIN("!", 0, 2)
{
    double v = POP_D();
    uint32_t slot = (uint32_t)POP_D();
    vars->memory[slot % (uint32_t)N_ELEMENTS(vars->memory)] = v;
    NEXT();
}

BUILTIN("dup", 2, 1)
{
    double v = POP_D();
    PUSH_D(v);
    PUSH_D(v);
    NEXT();
}

BUILTIN(" dupdup", 4, 1)
{
    double v = POP_D();
    PUSH_D(v);
    PUSH_D(v);
    PUSH_D(v);
    PUSH_D(v);
    NEXT();
}

BUILTIN("over", 3, 2)
{
    double v1 = POP_D();
    double v2 = POP_D();
    PUSH_D(v2);
    PUSH_D(v1);
    PUSH_D(v2);
    NEXT();
}

BUILTIN("2dup", 4, 2)
{
    double v1 = POP_D();
    double v2 = POP_D();
    PUSH_D(v2);
    PUSH_D(v1);
    PUSH_D(v2);
    PUSH_D(v1);
    NEXT();
}

BUILTIN("z+", 2, 4)
{
    double v1 = POP_D();
    double v2 = POP_D();
    double v3 = POP_D();
    double v4 = POP_D();
    PUSH_D(v2 + v4);
    PUSH_D(v1 + v3);
    NEXT();
}

BUILTIN("z*", 2, 4)
{
    double v1 = POP_D();
    double v2 = POP_D();
    double v3 = POP_D();
    double v4 = POP_D();
    PUSH_D(v4 * v2 - v3 * v1);
    PUSH_D(v4 * v1 + v3 * v2);
    NEXT();
}

BUILTIN("drop", 0, 1)
{
    DROP_D();
    NEXT();
}

BUILTIN("swap", 2, 2)
{
    double v1 = POP_D();
    double v2 = POP_D();
    PUSH_D(v1);
    PUSH_D(v2);
    NEXT();
}

BUILTIN("rot", 3, 3)
{
    double v1 = POP_D();
    double v2 = POP_D();
    double v3 = POP_D();
    PUSH_D(v2);
    PUSH_D(v1);
    PUSH_D(v3);
    NEXT();
}

BUILTIN("-rot", 3, 3)
{
    double v1 = POP_D();
    double v2 = POP_D();
    double v3 = POP_D();
    PUSH_D(v1);
    PUSH_D(v3);
    PUSH_D(v2);
    NEXT();
}

BUILTIN(" -rotswap", 3, 3)
{
    double v1 = POP_D();
    double v2 = POP_D();
    double v3 = POP_D();
    PUSH_D(v1);
    PUSH_D(v2);
    PUSH_D(v3);
    NEXT();
}

BUILTIN("=", 1, 2)
{
    double v1 = POP_D();
    double v2 = POP_D();
    PUSH_D(v1 == v2 ? 1.0 : 0.0);
    NEXT();
}

BUILTIN("<>", 1, 2)
{
    double v1 = POP_D();
    double v2 = POP_D();
    PUSH_D(v1 != v2 ? 1.0 : 0.0);
    NEXT();
}

BUILTIN(">", 1, 2)
{
    double v1 = POP_D();
    double v2 = POP_D();
    PUSH_D(v2 > v1 ? 1.0 : 0.0);
    NEXT();
}

BUILTIN("<", 1, 2)
{
    double v1 = POP_D();
    double v2 = POP_D();
    PUSH_D(v2 < v1 ? 1.0 : 0.0);
    NEXT();
}

BUILTIN(">=", 1, 2)
{
    double v1 = POP_D();
    double v2 = POP_D();
    PUSH_D(v2 >= v1 ? 1.0 : 0.0);
    NEXT();
}

BUILTIN(" >=swap", 2, 3)
{
    double v1 = POP_D();
    double v2 = POP_D();
    double v3 = POP_D();

    PUSH_D(v2 >= v1 ? 1.0 : 0.0);
    PUSH_D(v3);
    NEXT();
}

BUILTIN("<=", 1, 2)
{
    double v1 = POP_D();
    double v2 = POP_D();
    PUSH_D(v2 <= v1 ? 1.0 : 0.0);
    NEXT();
}

BUILTIN("+", 1, 2)
{
    PUSH_D(POP_D() + POP_D());
    NEXT();
}

BUILTIN(" fma", 1, 3)
{
    double m1 = POP_D();
    double m2 = POP_D();
    double a = POP_D();
    PUSH_D(fma(m1, m2, a));
    NEXT();
}

BUILTIN(" fms", 1, 3)
{
    double m1 = POP_D();
    double m2 = POP_D();
    double a = POP_D();
    PUSH_D(fma(-m1, m2, a));
    NEXT();
}

BUILTIN("*", 1, 2)
{
    PUSH_D(POP_D() * POP_D());
    NEXT();
}

BUILTIN("-", 1, 2)
{
    double v = POP_D();
    PUSH_D(POP_D() - v);
    NEXT();
}

BUILTIN("/", 1, 2)
{
    double v = POP_D();
    if (UNLIKELY(v == 0.0)) {
        DROP_D();
        PUSH_D(0.0);
    } else {
        PUSH_D(POP_D() / v);
    }
    NEXT();
}

BUILTIN("mod", 1, 2)
{
    double v = POP_D();
    double u = POP_D();
    PUSH_D(UNLIKELY(v == 0.0) ? 0.0 : u - v * floor(u / v));
    NEXT();
}

BUILTIN("pow", 1, 2)
{
    double v = POP_D();
    PUSH_D(pow(fabs(POP_D()), v));
    NEXT();
}

BUILTIN("**", 1, 2)
{
    double v = POP_D();
    PUSH_D(pow(fabs(POP_D()), v));
    NEXT();
}

BUILTIN("atan2", 1, 2)
{
    double v = POP_D();
    PUSH_D(atan2(POP_D(), v));
    NEXT();
}

BUILTIN(" hypot", 1, 2)
{
    double v = POP_D();
    PUSH_D(hypot(POP_D(), v));
    NEXT();
}

BUILTIN("and", 1, 2)
{
    double v = POP_D();
    PUSH_D((POP_D() != 0.0 && v != 0.0) ? 1.0 : 0.0);
    NEXT();
}

BUILTIN("or", 1, 2)
{
    double v = POP_D();
    PUSH_D((POP_D() != 0.0 || v != 0.0) ? 1.0 : 0.0);
    NEXT();
}

BUILTIN("not", 1, 1)
{
    PUSH_D(POP_D() != 0.0 ? 0.0 : 1.0);
    NEXT();
}

BUILTIN("min", 1, 2)
{
    PUSH_D(fmin(POP_D(), POP_D()));
    NEXT();
}

BUILTIN("max", 1, 2)
{
    PUSH_D(fmax(POP_D(), POP_D()));
    NEXT();
}

BUILTIN(" clamp", 1, 3)
{
    double b1 = POP_D();
    double b2 = POP_D();
    double v = POP_D();
    double lo = fmin(b1, b2);
    double hi = fmax(b1, b2);
    PUSH_D(fmin(fmax(v, lo), hi));
    NEXT();
}

BUILTIN(" lt_mul", 1, 3)
{
    double rhs = POP_D();
    double lhs = POP_D();
    double v = POP_D();
    PUSH_D(lhs < rhs ? v : 0.0);
    NEXT();
}

BUILTIN(" gt_mul", 1, 3)
{
    double rhs = POP_D();
    double lhs = POP_D();
    double v = POP_D();
    PUSH_D(lhs > rhs ? v : 0.0);
    NEXT();
}

BUILTIN(" le_mul", 1, 3)
{
    double rhs = POP_D();
    double lhs = POP_D();
    double v = POP_D();
    PUSH_D(lhs <= rhs ? v : 0.0);
    NEXT();
}

BUILTIN(" ge_mul", 1, 3)
{
    double rhs = POP_D();
    double lhs = POP_D();
    double v = POP_D();
    PUSH_D(lhs >= rhs ? v : 0.0);
    NEXT();
}

BUILTIN("negate", 1, 1)
{
    PUSH_D(-POP_D());
    NEXT();
}

BUILTIN("sin", 1, 1)
{
    PUSH_D(sin(POP_D()));
    NEXT();
}

BUILTIN("cos", 1, 1)
{
    PUSH_D(cos(POP_D()));
    NEXT();
}

BUILTIN("tan", 1, 1)
{
    PUSH_D(tan(POP_D()));
    NEXT();
}

BUILTIN("log", 1, 1)
{
    PUSH_D(log(fabs(POP_D())));
    NEXT();
}

BUILTIN("exp", 1, 1)
{
    PUSH_D(exp(POP_D()));
    NEXT();
}

BUILTIN("sqrt", 1, 1)
{
    PUSH_D(sqrt(fabs(POP_D())));
    NEXT();
}

BUILTIN("floor", 1, 1)
{
    PUSH_D(floor(POP_D()));
    NEXT();
}

BUILTIN("ceil", 1, 1)
{
    PUSH_D(ceil(POP_D()));
    NEXT();
}

BUILTIN("abs", 1, 1)
{
    PUSH_D(fabs(POP_D()));
    NEXT();
}

BUILTIN_COMPILER("pi")
{
    EMIT(.callback = op_number);
    EMIT(.number = M_PI);
    return code;
}

BUILTIN("random", 1, 0)
{
    PUSH_D(drand48());
    NEXT();
}

BUILTIN(" mult2", 1, 1)
{
    *(d_stack - 1) *= 2.0;
    NEXT();
}

BUILTIN(" pow2", 1, 1)
{
    *(d_stack - 1) *= *(d_stack - 1);
    NEXT();
}

BUILTIN(" pow3", 1, 1)
{
    double v = fabs(*(d_stack - 1));
    *(d_stack - 1) = v * v * v;
    NEXT();
}

BUILTIN(" div2", 1, 1)
{
    *(d_stack - 1) /= 2.0;
    NEXT();
}

BUILTIN(" ndc", 1, 1)
{
    *(d_stack - 1) = fma(*(d_stack - 1), 2.0, -1.0);
    NEXT();
}

BUILTIN(" invndc", 1, 1)
{
    *(d_stack - 1) = fma(*(d_stack - 1), 0.5, 0.5);
    NEXT();
}

#undef NEXT

__attribute__((no_sanitize_address)) static void
register_builtins(struct forth_ctx *ctx)
{
    const struct forth_builtin *iter;

    LWAN_SECTION_FOREACH (forth_builtin, iter) {
        if (!new_builtin_word(ctx, iter)) {
            lwan_log_critical("could not register forth word: %s", iter->name);
        }
    }
    LWAN_SECTION_FOREACH (forth_compiler_builtin, iter) {
        if (!new_builtin_word(ctx, iter)) {
            lwan_log_critical("could not register forth word: %s", iter->name);
        }
    }
}

static void word_free(void *ptr)
{
    struct forth_word *word = ptr;

    if (!is_word_builtin(word))
        forth_code_reset(&word->code);
    free(word);
}

struct forth_ctx *forth_new(void)
{
    struct forth_ctx *ctx = malloc(sizeof(*ctx));

    if (!ctx)
        return NULL;

    ctx->words = hash_str_new(NULL, word_free);
    if (!ctx->words) {
        free(ctx);
        return NULL;
    }

    struct forth_word *word = new_user_word(ctx, " ");
    if (!word) {
        hash_unref(ctx->words);
        free(ctx);
        return NULL;
    }

    ctx->main = word;
    ctx->defining_word = word;
    ctx->row_entry_pc = 0;
    ctx->pixel_entry_pc = 0;

    register_builtins(ctx);

    return ctx;
}

void forth_free(struct forth_ctx *ctx)
{
    if (!ctx)
        return;

    hash_unref(ctx->words);
    free(ctx);
}

size_t forth_d_stack_len(const struct forth_ctx *ctx,
                         const struct forth_vars *vars)
{
    return (size_t)(vars->final_d_stack_ptr - ctx->d_stack);
}

double forth_d_stack_pop(struct forth_vars *vars)
{
    vars->final_d_stack_ptr--;
    double v = *vars->final_d_stack_ptr;
    return v;
}

#if defined(FUZZ_TEST)
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    struct forth_ctx *ctx = forth_new();
    if (!ctx)
        return 1;

    char *input = strndup((const char *)data, size);
    if (!input) {
        forth_free(ctx);
        return 1;
    }

    if (!forth_parse_string(ctx, input)) {
        forth_free(ctx);
        free(input);
        return 1;
    }

    free(input);

    struct forth_vars vars = {.x = 1, .y = 0};
    forth_run(ctx, &vars);

    forth_free(ctx);

    return 0;
}
#elif defined(MAIN)
int main(int argc, char *argv[])
{
    (void)argc;
    (void)argv;

    struct forth_ctx *ctx = forth_new();
    if (!ctx)
        return 1;

    if (!forth_parse_string(ctx,
                            ": nice 60 5 4 + + ; : juanita 400 10 5 5 + + + ; "
                            "x if nice else juanita then 2 * 4 / 2 *")) {
        lwan_log_critical("could not parse forth program");
        __builtin_unreachable();
    }

    printf("running with x=0\n");
    struct forth_vars vars = {.x = 0, .y = 0};
    if (forth_run(ctx, &vars)) {
        printf("D stack: %zu elems", forth_d_stack_len(ctx, &vars));
        for (size_t len = forth_d_stack_len(ctx, &vars); len; len--) {
            printf("   %lf", forth_d_stack_pop(&vars));
        }
    }

    printf("\nrunning with x=1\n");
    vars = (struct forth_vars){.x = 1, .y = 0};
    if (forth_run(ctx, &vars)) {
        printf("D stack: %zu elems", forth_d_stack_len(ctx, &vars));
        for (size_t len = forth_d_stack_len(ctx, &vars); len; len--) {
            printf("   %lf", forth_d_stack_pop(&vars));
        }
    }

    forth_free(ctx);

    return 0;
}
#endif
