/*
 * QEMU SDL audio driver
 *
 * Copyright (c) 2004-2005 Vassili Karpov (malc)
 *
 * Permission is hereby granted, free of charge, to any person obtaining a copy
 * of this software and associated documentation files (the "Software"), to deal
 * in the Software without restriction, including without limitation the rights
 * to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
 * copies of the Software, and to permit persons to whom the Software is
 * furnished to do so, subject to the following conditions:
 *
 * The above copyright notice and this permission notice shall be included in
 * all copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL
 * THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
 * LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
 * OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN
 * THE SOFTWARE.
 */

#include "qemu/osdep.h"
#include <math.h>
#include <SDL.h>
#include <SDL_thread.h>
#include "qemu/atomic.h"
#include "qemu/bswap.h"
#include "qemu/main-loop.h"
#include "qemu/module.h"
#include "qemu/error-report.h"
#include "qemu/timer.h"
#include "qapi/error.h"
#include "qemu/audio.h"
#include "qom/object.h"

#ifndef _WIN32
#ifdef __sun__
#define _POSIX_PTHREAD_SEMANTICS 1
#endif
#include <pthread.h>
#endif

#include "audio_int.h"
#include "trace.h"

#define TYPE_AUDIO_SDL "audio-sdl"
OBJECT_DECLARE_SIMPLE_TYPE(AudioSdl, AUDIO_SDL)

/*
 * Threshold (~-76.5 dBFS: +/-4 LSB at S16, 1.5e-4f at F32) clears Windows
 * Audio Engine (WASAPI/AudioDG) 16-bit +/-1..2 LSB TPDF dither while waking
 * instantaneously on any real audio signal.
 */
#define SDL_AUDIO_SILENCE_EPSILON_F32   1.5e-4f
#define SDL_AUDIO_SILENCE_THRESH_S8     1
#define SDL_AUDIO_SILENCE_THRESH_S16    4
#define SDL_AUDIO_SILENCE_THRESH_S32    (4LL << 16)
#define SDL_AUDIO_SILENCE_SUSPEND_MS    500u

static AudioBackendClass *audio_sdl_parent_class;

struct AudioSdl {
    AudioMixengBackend parent_obj;
};


#ifdef CONFIG_DARWIN
typedef struct SDLOpenRequest SDLOpenRequest;
#endif

typedef struct SDLVoiceOut {
    HWVoiceOut hw;
    int exit;
    int initialized;
    Audiodev *dev;
    SDL_AudioDeviceID devid;
    bool enabled;
    QEMUBH *suspend_bh;
    uint64_t silent_frames;
    bool suspend_requested;
    bool sdl_suspended;
    RateCtl suspend_rate;
#ifdef CONFIG_DARWIN
    SDL_AudioSpec spec_req;
    int64_t reopen_retry_ns;
    int64_t reopen_backoff_ns;
    SDLOpenRequest *reopen_req;
#endif
    /* Explicit, bounded synthetic-tone diagnosis only; never retain PCM. */
    bool continuity_valid;
    int16_t continuity_last[2];
    unsigned continuity_frames, continuity_active, continuity_step;
    int64_t continuity_time, continuity_gap;
} SDLVoiceOut;

typedef struct SDLVoiceIn {
    HWVoiceIn hw;
    int exit;
    int initialized;
    Audiodev *dev;
    SDL_AudioDeviceID devid;
} SDLVoiceIn;

static bool sdl_silence_suspend_enabled(void)
{
    static int cached = -1;

    if (unlikely(cached < 0)) {
        const char *env = getenv("QEMU_AUDIO_SILENCE_SUSPEND");
        cached = (env == NULL || strcmp(env, "0") != 0) ? 1 : 0;
    }
    return cached != 0;
}

static bool sdl_pcm_is_audible(const struct audio_pcm_info *info,
                               const void *buf, size_t bytes)
{
    const uint8_t *p = buf;

    switch (info->af) {
    case AUDIO_FORMAT_S8:
        for (size_t i = 0; i < bytes; i++) {
            int v = (int8_t)p[i];
            if (v > SDL_AUDIO_SILENCE_THRESH_S8 ||
                v < -SDL_AUDIO_SILENCE_THRESH_S8) {
                return true;
            }
        }
        return false;

    case AUDIO_FORMAT_U8:
        for (size_t i = 0; i < bytes; i++) {
            int v = (int)p[i] - 0x80;
            if (v > SDL_AUDIO_SILENCE_THRESH_S8 ||
                v < -SDL_AUDIO_SILENCE_THRESH_S8) {
                return true;
            }
        }
        return false;

    case AUDIO_FORMAT_S16:
        for (size_t i = 0; i + sizeof(int16_t) <= bytes;
             i += sizeof(int16_t)) {
            uint16_t u;
            int16_t s;
            memcpy(&u, p + i, sizeof(u));
            if (info->swap_endianness) {
                u = bswap16(u);
            }
            s = (int16_t)u;
            if (s > SDL_AUDIO_SILENCE_THRESH_S16 ||
                s < -SDL_AUDIO_SILENCE_THRESH_S16) {
                return true;
            }
        }
        return false;

    case AUDIO_FORMAT_U16:
        for (size_t i = 0; i + sizeof(uint16_t) <= bytes;
             i += sizeof(uint16_t)) {
            uint16_t u;
            int v;
            memcpy(&u, p + i, sizeof(u));
            if (info->swap_endianness) {
                u = bswap16(u);
            }
            v = (int)u - 0x8000;
            if (v > SDL_AUDIO_SILENCE_THRESH_S16 ||
                v < -SDL_AUDIO_SILENCE_THRESH_S16) {
                return true;
            }
        }
        return false;

    case AUDIO_FORMAT_S32:
        for (size_t i = 0; i + sizeof(int32_t) <= bytes;
             i += sizeof(int32_t)) {
            uint32_t u;
            int64_t s;
            memcpy(&u, p + i, sizeof(u));
            if (info->swap_endianness) {
                u = bswap32(u);
            }
            s = (int32_t)u;
            if (s > SDL_AUDIO_SILENCE_THRESH_S32 ||
                s < -SDL_AUDIO_SILENCE_THRESH_S32) {
                return true;
            }
        }
        return false;

    case AUDIO_FORMAT_U32:
        for (size_t i = 0; i + sizeof(uint32_t) <= bytes;
             i += sizeof(uint32_t)) {
            uint32_t u;
            int64_t v;
            memcpy(&u, p + i, sizeof(u));
            if (info->swap_endianness) {
                u = bswap32(u);
            }
            v = (int64_t)u - 0x80000000LL;
            if (v > SDL_AUDIO_SILENCE_THRESH_S32 ||
                v < -SDL_AUDIO_SILENCE_THRESH_S32) {
                return true;
            }
        }
        return false;

    case AUDIO_FORMAT_F32:
        for (size_t i = 0; i + sizeof(float) <= bytes; i += sizeof(float)) {
            uint32_t u;
            float f;
            memcpy(&u, p + i, sizeof(u));
            if (info->swap_endianness) {
                u = bswap32(u);
            }
            memcpy(&f, &u, sizeof(f));
            if (fabsf(f) > SDL_AUDIO_SILENCE_EPSILON_F32) {
                return true;
            }
        }
        return false;

    default:
        return true;
    }
}

static inline SDL_AudioDeviceID sdl_lock_out(SDLVoiceOut *sdl)
{
    SDL_AudioDeviceID devid = sdl->devid;

    if (devid) {
        SDL_LockAudioDevice(devid);
    }
    return devid;
}

static inline void sdl_unlock_out(SDL_AudioDeviceID devid)
{
    if (devid) {
        SDL_UnlockAudioDevice(devid);
    }
}

static int aud_to_sdlfmt (AudioFormat fmt)
{
    switch (fmt) {
    case AUDIO_FORMAT_S8:
        return AUDIO_S8;

    case AUDIO_FORMAT_U8:
        return AUDIO_U8;

    case AUDIO_FORMAT_S16:
        return AUDIO_S16LSB;

    case AUDIO_FORMAT_U16:
        return AUDIO_U16LSB;

    case AUDIO_FORMAT_S32:
        return AUDIO_S32LSB;

    /* no unsigned 32-bit support in SDL */

    case AUDIO_FORMAT_F32:
        return AUDIO_F32LSB;

    default:
        error_report("sdl: internal logic error: bad audio format %d", fmt);
        return AUDIO_U8;
    }
}

static int sdl_to_audfmt(int sdlfmt, AudioFormat *fmt, bool *big_endian)
{
    switch (sdlfmt) {
    case AUDIO_S8:
        *big_endian = false;
        *fmt = AUDIO_FORMAT_S8;
        break;

    case AUDIO_U8:
        *big_endian = false;
        *fmt = AUDIO_FORMAT_U8;
        break;

    case AUDIO_S16LSB:
        *big_endian = false;
        *fmt = AUDIO_FORMAT_S16;
        break;

    case AUDIO_U16LSB:
        *big_endian = false;
        *fmt = AUDIO_FORMAT_U16;
        break;

    case AUDIO_S16MSB:
        *big_endian = true;
        *fmt = AUDIO_FORMAT_S16;
        break;

    case AUDIO_U16MSB:
        *big_endian = true;
        *fmt = AUDIO_FORMAT_U16;
        break;

    case AUDIO_S32LSB:
        *big_endian = false;
        *fmt = AUDIO_FORMAT_S32;
        break;

    case AUDIO_S32MSB:
        *big_endian = true;
        *fmt = AUDIO_FORMAT_S32;
        break;

    case AUDIO_F32LSB:
        *big_endian = false;
        *fmt = AUDIO_FORMAT_F32;
        break;

    case AUDIO_F32MSB:
        *big_endian = true;
        *fmt = AUDIO_FORMAT_F32;
        break;

    default:
        error_report("sdl: unrecognized audio format %d", sdlfmt);
        return -1;
    }

    return 0;
}

/*
 * When coreaudiod doesn't answer, SDL_OpenAudioDevice can wait forever, and
 * QEMU opens voices during device setup, so the VM never starts. Open on a
 * detached thread with a bounded deadline; if abandoned, the thread cleans up
 * whenever Core Audio responds. Devices open paused, so a late one never calls
 * back into a voice.
 */
#define SDL_OPEN_TIMEOUT_SECONDS    5

static const char *sdl_selected_device(int rec)
{
    /*
     * The embedding app resolves its persisted Core Audio UID against the
     * current device list before launch. NULL retains SDL's default routing;
     * an unavailable named device must fail instead of changing microphones.
     */
    const char *selected = getenv(rec ? "VIM_AUDIO_INPUT_DEVICE" :
                                        "VIM_AUDIO_OUTPUT_DEVICE");
    return selected && *selected ? selected : NULL;
}

#ifndef _WIN32
typedef struct SDLOpenRequest {
    char *device;
    int rec;
    SDL_AudioSpec req, obt;
    SDL_AudioDeviceID devid;
    char error[256];
    int64_t start_ns;
    int64_t done_ns;
    bool done, abandoned;
    pthread_mutex_t lock;
    pthread_cond_t finished;
} SDLOpenRequest;

/*
 * Cap concurrent SDL_OpenAudioDevice threads to one per direction (0 = output,
 * 1 = input). If coreaudiod wedges and a request is abandoned, the slot stays
 * occupied until that thread actually exits SDL_OpenAudioDevice /
 * SDL_CloseAudioDevice, preventing thread leaks and repeated BQL stalls.
 */
static int sdl_open_in_flight[2];

static void sdl_open_request_free(SDLOpenRequest *open)
{
    pthread_cond_destroy(&open->finished);
    pthread_mutex_destroy(&open->lock);
    g_free(open->device);
    g_free(open);
}

static void *sdl_open_thread(void *opaque)
{
    SDLOpenRequest *open = opaque;
    int dir = !!open->rec;
    SDL_AudioDeviceID devid = SDL_OpenAudioDevice(open->device, open->rec,
                                                  &open->req, &open->obt, 0);
    int64_t done_ns = qemu_clock_get_ns(QEMU_CLOCK_REALTIME);

    pthread_mutex_lock(&open->lock);
    bool abandoned = open->abandoned;
    open->devid = devid;
    open->done_ns = done_ns;
    open->done = true;
    if (!devid) {
        g_strlcpy(open->error, SDL_GetError(), sizeof(open->error));
    }
    if (!abandoned) {
        qatomic_dec(&sdl_open_in_flight[dir]);
    }
    pthread_cond_signal(&open->finished);
    pthread_mutex_unlock(&open->lock);

    if (abandoned) {
        if (devid) {
            SDL_CloseAudioDevice(devid);
        }
        sdl_open_request_free(open);
        qatomic_dec(&sdl_open_in_flight[dir]);
    }
    return NULL;
}

static SDLOpenRequest *sdl_open_request_start(const char *device, int rec,
                                              const SDL_AudioSpec *req,
                                              const char **error,
                                              bool *busy)
{
    int dir = !!rec;
    SDLOpenRequest *open;
    pthread_t thread;
    sigset_t new, old;
    int err, restore_err;

    if (busy) {
        *busy = false;
    }
    if (qatomic_cmpxchg(&sdl_open_in_flight[dir], 0, 1) != 0) {
        if (busy) {
            *busy = true;
        }
        *error = "Core Audio open already in progress";
        return NULL;
    }

    /* Make sure potential threads created by SDL don't hog signals. */
    err = sigfillset(&new);
    if (err) {
        qatomic_dec(&sdl_open_in_flight[dir]);
        *error = strerror(errno);
        return NULL;
    }
    err = pthread_sigmask(SIG_BLOCK, &new, &old);
    if (err) {
        qatomic_dec(&sdl_open_in_flight[dir]);
        *error = strerror(err);
        return NULL;
    }

    open = g_new0(SDLOpenRequest, 1);
    open->device = g_strdup(device);
    open->rec = rec;
    open->req = *req;
    open->start_ns = qemu_clock_get_ns(QEMU_CLOCK_REALTIME);
    pthread_mutex_init(&open->lock, NULL);
    pthread_cond_init(&open->finished, NULL);

    err = pthread_create(&thread, NULL, sdl_open_thread, open);

    restore_err = pthread_sigmask(SIG_SETMASK, &old, NULL);
    if (restore_err) {
        error_report("sdl: pthread_sigmask (restore) failed: %s",
                     strerror(restore_err));
        /* We have failed to restore original signal mask, all bets are off,
           so exit the process */
        exit(EXIT_FAILURE);
    }

    if (err) {
        sdl_open_request_free(open);
        qatomic_dec(&sdl_open_in_flight[dir]);
        *error = "could not start a thread";
        return NULL;
    }
    pthread_detach(thread);
    return open;
}

static bool sdl_open_request_wait(SDLOpenRequest *open, int timeout_ms,
                                  bool abandon_on_timeout)
{
    bool done;

    pthread_mutex_lock(&open->lock);
    if (!open->done && timeout_ms > 0) {
        struct timespec deadline;

        clock_gettime(CLOCK_REALTIME, &deadline);
        deadline.tv_sec += timeout_ms / 1000;
        deadline.tv_nsec += (long)(timeout_ms % 1000) * 1000000L;
        if (deadline.tv_nsec >= 1000000000L) {
            deadline.tv_sec += 1;
            deadline.tv_nsec -= 1000000000L;
        }
        while (!open->done &&
               pthread_cond_timedwait(&open->finished, &open->lock,
                                      &deadline) == 0) {
        }
    }
    done = open->done;
    if (!done && abandon_on_timeout) {
        open->abandoned = true;
    }
    pthread_mutex_unlock(&open->lock);
    return done;
}

#ifdef CONFIG_DARWIN
static void sdl_open_request_abandon(SDLOpenRequest *open)
{
    bool done;

    pthread_mutex_lock(&open->lock);
    done = open->done;
    open->abandoned = !done;
    pthread_mutex_unlock(&open->lock);

    if (done) {
        if (open->devid) {
            SDL_CloseAudioDevice(open->devid);
        }
        sdl_open_request_free(open);
    }
}
#endif

/* Returns 0 with the reason in error, within SDL_OPEN_TIMEOUT_SECONDS. */
static SDL_AudioDeviceID sdl_open_bounded(const char *device, int rec,
                                          SDL_AudioSpec *req,
                                          SDL_AudioSpec *obt,
                                          const char **error)
{
    static char reason[256];
    SDLOpenRequest *open;
    SDL_AudioDeviceID devid;

    open = sdl_open_request_start(device, rec, req, error, NULL);
    if (!open) {
        return 0;
    }

    if (!sdl_open_request_wait(open, SDL_OPEN_TIMEOUT_SECONDS * 1000, true)) {
        *error = "Core Audio didn't answer";
        return 0;
    }

    devid = open->devid;
    if (devid) {
        *obt = open->obt;
    } else {
        g_strlcpy(reason, open->error, sizeof(reason));
        *error = reason;
    }
    sdl_open_request_free(open);
    return devid;
}
#endif /* !_WIN32 */

static SDL_AudioDeviceID sdl_open(SDL_AudioSpec *req, SDL_AudioSpec *obt,
                                  int rec)
{
    /* QEMU retries a failed voice. Stay silent in that direction until the next launch. */
    static bool failed[2];
    const char *open_error = NULL;
    SDL_AudioDeviceID devid;

    if (failed[!!rec]) {
        return 0;
    }

#ifndef _WIN32
    devid = sdl_open_bounded(sdl_selected_device(rec), rec, req, obt,
                             &open_error);
#else
    devid = SDL_OpenAudioDevice(sdl_selected_device(rec), rec, req, obt, 0);
    if (!devid) {
        open_error = SDL_GetError();
    }
#endif
    if (!devid) {
        failed[!!rec] = true;
        error_report("SDL_OpenAudioDevice for %s failed: %s",
                     rec ? "recording" : "playback", open_error);
    }
    return devid;
}

#ifdef CONFIG_DARWIN
#define SDL_REOPEN_WAIT_MS              200
#define SDL_REOPEN_BACKOFF_MIN_NS       NANOSECONDS_PER_SECOND
#define SDL_REOPEN_TIMEOUT_BACKOFF_NS   \
    ((int64_t)SDL_OPEN_TIMEOUT_SECONDS * NANOSECONDS_PER_SECOND)
#define SDL_REOPEN_BACKOFF_MAX_NS       (30LL * NANOSECONDS_PER_SECOND)
#define SDL_REOPEN_STALE_NS             \
    ((int64_t)SDL_AUDIO_SILENCE_SUSPEND_MS * (NANOSECONDS_PER_SECOND / 1000))

static void sdl_reopen_backoff(SDLVoiceOut *sdl, int64_t now, int64_t min_ns)
{
    int64_t next = sdl->reopen_backoff_ns ?
        sdl->reopen_backoff_ns * 2 : min_ns;
    if (next < min_ns) {
        next = min_ns;
    }
    if (next > SDL_REOPEN_BACKOFF_MAX_NS) {
        next = SDL_REOPEN_BACKOFF_MAX_NS;
    }
    sdl->reopen_backoff_ns = next;
    sdl->reopen_retry_ns = now + next;
}

static void sdl_abandon_reopen_out(SDLVoiceOut *sdl)
{
    SDLOpenRequest *req = sdl->reopen_req;

    if (!req) {
        return;
    }
    sdl->reopen_req = NULL;
    sdl_open_request_abandon(req);
}

/*
 * Non-blocking housekeeping for an in-flight asynchronous reopen while the
 * voice stays silent: abandon past the 5s timeout, or close a paused device
 * that completed and went unclaimed past SDL_REOPEN_STALE_NS so CoreAudio
 * does not keep an idle AudioQueue alive.
 */
static void sdl_reap_idle_reopen_out(SDLVoiceOut *sdl)
{
    SDLOpenRequest *req = sdl->reopen_req;
    int64_t now;
    bool done;
    int64_t done_ns;

    if (!req) {
        return;
    }
    pthread_mutex_lock(&req->lock);
    done = req->done;
    done_ns = req->done_ns;
    pthread_mutex_unlock(&req->lock);
    now = qemu_clock_get_ns(QEMU_CLOCK_REALTIME);

    if (done) {
        if (!req->devid) {
            error_report("SDL_OpenAudioDevice for playback failed: %s",
                         req->error);
            sdl->reopen_req = NULL;
            sdl_open_request_free(req);
            sdl_reopen_backoff(sdl, now, SDL_REOPEN_BACKOFF_MIN_NS);
        } else if (now - done_ns >= SDL_REOPEN_STALE_NS) {
            sdl_abandon_reopen_out(sdl);
        }
    } else if (now - req->start_ns >= SDL_REOPEN_TIMEOUT_BACKOFF_NS) {
        error_report("SDL_OpenAudioDevice for playback failed: "
                     "Core Audio didn't answer");
        sdl_abandon_reopen_out(sdl);
        sdl_reopen_backoff(sdl, now, SDL_REOPEN_TIMEOUT_BACKOFF_NS);
    }
}
#endif

static void sdl_close_out(SDLVoiceOut *sdl)
{
#ifdef CONFIG_DARWIN
    sdl_abandon_reopen_out(sdl);
#endif
    if (sdl->initialized) {
        SDL_LockAudioDevice(sdl->devid);
        sdl->exit = 1;
        SDL_UnlockAudioDevice(sdl->devid);
        SDL_PauseAudioDevice(sdl->devid, 1);
        sdl->initialized = 0;
    }
    if (sdl->devid) {
        SDL_CloseAudioDevice(sdl->devid);
        sdl->devid = 0;
    }
}

#ifdef CONFIG_DARWIN
static bool sdl_reopen_out(SDLVoiceOut *sdl)
{
    int64_t now = qemu_clock_get_ns(QEMU_CLOCK_REALTIME);
    SDLOpenRequest *req = sdl->reopen_req;
    bool done;

    if (sdl->devid) {
        return true;
    }
    if (!req) {
        const char *open_error = NULL;
        bool busy = false;

        if (sdl->reopen_retry_ns && now < sdl->reopen_retry_ns) {
            return false;
        }
        req = sdl_open_request_start(sdl_selected_device(0), 0,
                                     &sdl->spec_req, &open_error, &busy);
        if (!req) {
            if (!busy) {
                error_report("SDL_OpenAudioDevice for playback failed: %s",
                             open_error);
            }
            sdl_reopen_backoff(sdl, now,
                               busy ? SDL_REOPEN_TIMEOUT_BACKOFF_NS :
                                      SDL_REOPEN_BACKOFF_MIN_NS);
            return false;
        }
        sdl->reopen_req = req;
        /*
         * Wait briefly so healthy CoreAudio opens (typically 5-30 ms) resume
         * playback on the current buffer without stalling BQL for 5 seconds
         * if coreaudiod is wedged; later ticks poll non-blockingly until the
         * request completes or hits the 5s timeout.
         */
        done = sdl_open_request_wait(req, SDL_REOPEN_WAIT_MS, false);
        now = qemu_clock_get_ns(QEMU_CLOCK_REALTIME);
    } else {
        done = sdl_open_request_wait(req, 0, false);
    }

    if (!done) {
        if (now - req->start_ns >= SDL_REOPEN_TIMEOUT_BACKOFF_NS) {
            error_report("SDL_OpenAudioDevice for playback failed: "
                         "Core Audio didn't answer");
            sdl_abandon_reopen_out(sdl);
            sdl_reopen_backoff(sdl, now, SDL_REOPEN_TIMEOUT_BACKOFF_NS);
        }
        return false;
    }

    sdl->reopen_req = NULL;
    if (!req->devid) {
        error_report("SDL_OpenAudioDevice for playback failed: %s",
                     req->error);
        sdl_open_request_free(req);
        sdl_reopen_backoff(sdl, now, SDL_REOPEN_BACKOFF_MIN_NS);
        return false;
    }

    sdl->exit = 0;
    sdl->devid = req->devid;
    sdl->reopen_retry_ns = 0;
    sdl->reopen_backoff_ns = 0;
    sdl->initialized = 1;
    sdl_open_request_free(req);
    return true;
}
#endif

/*
 * Main-loop BH scheduled by sdl_callback_out after 500 ms of pure silence /
 * underrun. Calling SDL_PauseAudioDevice() (and closing the device on macOS so
 * SDL's CoreAudio AudioQueue stops and releases coreaudiod power assertions)
 * here — never inside sdl_callback_out and never while holding the SDL audio
 * lock — avoids lock-order deadlocks.
 */
static void sdl_suspend_bh_cb(void *opaque)
{
    SDLVoiceOut *sdl = opaque;
    SDL_AudioDeviceID devid;
    bool should_suspend;

    devid = sdl_lock_out(sdl);
    should_suspend = sdl->suspend_requested && sdl->enabled &&
                     !sdl->sdl_suspended && !sdl->exit && devid != 0;
    if (should_suspend) {
        sdl->suspend_requested = false;
        sdl->sdl_suspended = true;
#ifdef CONFIG_DARWIN
        sdl->exit = 1;
#endif
    }
    sdl_unlock_out(devid);

    if (!should_suspend) {
        return;
    }

    SDL_PauseAudioDevice(devid, 1);
#ifdef CONFIG_DARWIN
    /*
     * SDL2/SDL3's CoreAudio backend keeps its AudioQueue running and feeding
     * silence while paused, keeping coreaudiod active and holding idle sleep
     * assertions. Closing the device disposes the AudioQueue; sdl_reopen_out()
     * reopens it transparently when audible PCM arrives.
     */
    SDL_CloseAudioDevice(devid);
    sdl->devid = 0;
    sdl->initialized = 0;
#endif

    devid = sdl_lock_out(sdl);
    if (sdl->sdl_suspended) {
        sdl->hw.pending_emul = 0;
        sdl->hw.pos_emul = 0;
        audio_rate_start(&sdl->suspend_rate);
    }
    sdl_unlock_out(devid);
}

static void sdl_measure_output(SDLVoiceOut *sdl, const Uint8 *data, int bytes)
{
    HWVoiceOut *hw = &sdl->hw;
    if (hw->info.af != AUDIO_FORMAT_S16 || hw->info.nchannels != 2 ||
        hw->info.swap_endianness || bytes % 4) {
        return;
    }
    int64_t now = g_get_monotonic_time();
    if (sdl->continuity_time) {
        sdl->continuity_gap = MAX(sdl->continuity_gap, now - sdl->continuity_time);
    }
    sdl->continuity_time = now;
    const int16_t *pcm = (const int16_t *)data;
    for (int i = 0; i < bytes / 4; i++) {
        if (abs(pcm[2 * i]) > 8 || abs(pcm[2 * i + 1]) > 8) {
            sdl->continuity_active++;
        }
        for (int channel = 0; channel < 2; channel++) {
            int sample = pcm[2 * i + channel];
            if (sdl->continuity_valid) {
                sdl->continuity_step = MAX(sdl->continuity_step,
                    (unsigned)abs(sample - sdl->continuity_last[channel]));
            }
            sdl->continuity_last[channel] = sample;
        }
        sdl->continuity_valid = true;
    }
    sdl->continuity_frames += bytes / 4;
    if (sdl->continuity_frames >= hw->info.freq) {
        /* One summary/second, no sample values, per-buffer logging or files. */
        trace_audio_sdl_continuity(sdl->continuity_frames,
            sdl->continuity_active, sdl->continuity_step, sdl->continuity_gap);
        sdl->continuity_frames = sdl->continuity_active = sdl->continuity_step = 0;
        sdl->continuity_gap = 0;
    }
}

static void sdl_callback_out(void *opaque, Uint8 *buf, int len)
{
    SDLVoiceOut *sdl = opaque;
    HWVoiceOut *hw = &sdl->hw;
    int requested = len;
    Uint8 *original = buf;
    size_t filled = 0;
    bool audible = false;

    if (sdl->exit || sdl->sdl_suspended) {
        if (len && hw->info.bytes_per_frame > 0) {
            audio_pcm_info_clear_buf(&hw->info, buf,
                                     len / hw->info.bytes_per_frame);
        }
        return;
    }

    while (hw->pending_emul && len) {
        size_t write_len, start;

        start = audio_ring_posb(hw->pos_emul, hw->pending_emul,
                                hw->size_emul);
        assert(start < hw->size_emul);

        write_len = MIN(MIN(hw->pending_emul, len),
                        hw->size_emul - start);

        memcpy(buf, hw->buf_emul + start, write_len);
        hw->pending_emul -= write_len;
        len -= write_len;
        buf += write_len;
        filled += write_len;
    }

    /* clear remaining buffer that we couldn't fill with data */
    if (len) {
        /* Opt-in timing diagnostics only, never record sample contents. */
        trace_audio_sdl_underrun(requested, len);
        audio_pcm_info_clear_buf(&hw->info, buf,
                                 len / hw->info.bytes_per_frame);
    }
    if (trace_event_get_state_backends(TRACE_AUDIO_SDL_CONTINUITY)) {
        sdl_measure_output(sdl, original, requested);
    } else if (sdl->continuity_valid) {
        sdl->continuity_valid = false;
        sdl->continuity_frames = sdl->continuity_active = sdl->continuity_step = 0;
        sdl->continuity_time = sdl->continuity_gap = 0;
    }

    audible = (filled > 0) && sdl_pcm_is_audible(&hw->info, original, filled);
    if (audible) {
        sdl->silent_frames = 0;
        sdl->suspend_requested = false;
    } else if (sdl_silence_suspend_enabled() &&
               sdl->enabled && !sdl->sdl_suspended) {
        uint64_t threshold_frames = hw->info.freq > 0 ?
            ((uint64_t)hw->info.freq * SDL_AUDIO_SILENCE_SUSPEND_MS / 1000u) :
            24000u;
        uint64_t cb_frames = hw->info.bytes_per_frame > 0 ?
            ((uint64_t)requested / hw->info.bytes_per_frame) : 0;
        sdl->silent_frames += cb_frames;
        if (sdl->silent_frames >= threshold_frames &&
            !sdl->suspend_requested && sdl->suspend_bh) {
            sdl->suspend_requested = true;
            qemu_bh_schedule(sdl->suspend_bh);
        }
    }
}

static void sdl_close_in(SDLVoiceIn *sdl)
{
    if (sdl->initialized) {
        SDL_LockAudioDevice(sdl->devid);
        sdl->exit = 1;
        SDL_UnlockAudioDevice(sdl->devid);
        SDL_PauseAudioDevice(sdl->devid, 1);
        sdl->initialized = 0;
    }
    if (sdl->devid) {
        SDL_CloseAudioDevice(sdl->devid);
        sdl->devid = 0;
    }
}

static void sdl_callback_in(void *opaque, Uint8 *buf, int len)
{
    SDLVoiceIn *sdl = opaque;
    HWVoiceIn *hw = &sdl->hw;

    if (sdl->exit) {
        return;
    }

    while (hw->pending_emul < hw->size_emul && len) {
        size_t read_len = MIN(len, MIN(hw->size_emul - hw->pos_emul,
                                       hw->size_emul - hw->pending_emul));

        memcpy(hw->buf_emul + hw->pos_emul, buf, read_len);

        hw->pending_emul += read_len;
        hw->pos_emul = (hw->pos_emul + read_len) % hw->size_emul;
        len -= read_len;
        buf += read_len;
    }
}

#define SDL_WRAPPER_FUNC(name, ret_type, args_decl, args, dir) \
    static ret_type glue(sdl_, name)args_decl                  \
    {                                                          \
        ret_type ret;                                          \
        glue(SDLVoice, dir) *sdl = (glue(SDLVoice, dir) *)hw;  \
                                                               \
        SDL_LockAudioDevice(sdl->devid);                       \
        ret = glue(audio_generic_, name)args;                  \
        SDL_UnlockAudioDevice(sdl->devid);                     \
                                                               \
        return ret;                                            \
    }

#define SDL_WRAPPER_VOID_FUNC(name, args_decl, args, dir)      \
    static void glue(sdl_, name)args_decl                      \
    {                                                          \
        glue(SDLVoice, dir) *sdl = (glue(SDLVoice, dir) *)hw;  \
                                                               \
        SDL_LockAudioDevice(sdl->devid);                       \
        glue(audio_generic_, name)args;                        \
        SDL_UnlockAudioDevice(sdl->devid);                     \
    }

static size_t sdl_buffer_get_free(HWVoiceOut *hw)
{
    SDLVoiceOut *sdl = (SDLVoiceOut *)hw;
    SDL_AudioDeviceID devid;
    size_t ret;

    devid = sdl_lock_out(sdl);

    /*
     * While SDL audio is silence-suspended, sdl_callback_out is stopped; pace
     * virtual consumption of queued silent bytes at the hardware sample rate so
     * guest audio DMA never overruns and future audible PCM continues flowing
     * into sdl_put_buffer_out() to wake playback instantaneously.
     */
    if (sdl->sdl_suspended && hw->pending_emul > 0) {
        size_t drain = audio_rate_get_bytes(&sdl->suspend_rate, &hw->info,
                                            hw->pending_emul);
        hw->pending_emul -= drain;
    }

    ret = audio_generic_buffer_get_free(hw);

    sdl_unlock_out(devid);
    return ret;
}

static void *sdl_get_buffer_out(HWVoiceOut *hw, size_t *size)
{
    SDLVoiceOut *sdl = (SDLVoiceOut *)hw;
    SDL_AudioDeviceID devid;
    void *ret;

    devid = sdl_lock_out(sdl);
    ret = audio_generic_get_buffer_out(hw, size);
    sdl_unlock_out(devid);
    return ret;
}

static size_t sdl_put_buffer_out(HWVoiceOut *hw, void *buf, size_t size)
{
    SDLVoiceOut *sdl = (SDLVoiceOut *)hw;
    SDL_AudioDeviceID devid;
    size_t ret;
    bool need_resume = false;

    devid = sdl_lock_out(sdl);

    ret = audio_generic_put_buffer_out(hw, buf, size);

    if ((sdl->sdl_suspended || sdl->suspend_requested) &&
        ret > 0 && sdl_pcm_is_audible(&hw->info, buf, ret)) {
        sdl->silent_frames = 0;
        sdl->suspend_requested = false;
        if (sdl->sdl_suspended) {
            sdl->sdl_suspended = false;
            /* Drop buffered leading silence so audible playback starts immediately. */
            hw->pending_emul = ret;
            need_resume = true;
        }
    }

    sdl_unlock_out(devid);

    /* Never call SDL_OpenAudioDevice / SDL_PauseAudioDevice while holding audio lock. */
    if (need_resume && sdl->enabled) {
#ifdef CONFIG_DARWIN
        if (!sdl->devid && !sdl_reopen_out(sdl)) {
            sdl->sdl_suspended = true;
            audio_rate_start(&sdl->suspend_rate);
            return ret;
        }
#endif
        if (sdl->devid) {
            SDL_PauseAudioDevice(sdl->devid, 0);
        }
    }
#ifdef CONFIG_DARWIN
    else if (sdl->reopen_req) {
        sdl_reap_idle_reopen_out(sdl);
    }
#endif

    return ret;
}

static size_t sdl_write(HWVoiceOut *hw, void *buf, size_t size)
{
    /*
     * audio_generic_write() routes through buffer_get_free / get_buffer_out /
     * put_buffer_out, each managing the SDL device lock and waking suspended
     * playback on audible PCM without holding the lock across pause/unpause.
     */
    return audio_generic_write(hw, buf, size);
}

SDL_WRAPPER_FUNC(read, size_t, (HWVoiceIn *hw, void *buf, size_t size),
                 (hw, buf, size), In)
SDL_WRAPPER_FUNC(get_buffer_in, void *, (HWVoiceIn *hw, size_t *size),
                 (hw, size), In)
SDL_WRAPPER_VOID_FUNC(put_buffer_in, (HWVoiceIn *hw, void *buf, size_t size),
                      (hw, buf, size), In)
#undef SDL_WRAPPER_FUNC
#undef SDL_WRAPPER_VOID_FUNC

static void sdl_fini_out(HWVoiceOut *hw)
{
    SDLVoiceOut *sdl = (SDLVoiceOut *)hw;

    sdl_close_out(sdl);
    if (sdl->suspend_bh) {
        qemu_bh_delete(sdl->suspend_bh);
        sdl->suspend_bh = NULL;
    }
}

static int sdl_init_out(HWVoiceOut *hw, struct audsettings *as)
{
    SDLVoiceOut *sdl = (SDLVoiceOut *)hw;
    SDL_AudioSpec req, obt;
    int err;
    Audiodev *dev = hw->s->dev;
    AudiodevSdlPerDirectionOptions *spdo = dev->u.sdl.out;
    struct audsettings obt_as;

    req.freq = as->freq;
    req.format = aud_to_sdlfmt (as->fmt);
    req.channels = as->nchannels;
    /* SDL samples are QEMU frames */
    req.samples = audio_buffer_frames(
        qapi_AudiodevSdlPerDirectionOptions_base(spdo), as, 11610);
    req.callback = sdl_callback_out;
    req.userdata = sdl;

    sdl->dev = dev;
    sdl->devid = sdl_open(&req, &obt, 0);
    if (!sdl->devid) {
        return -1;
    }

    err = sdl_to_audfmt(obt.format, &obt_as.fmt, &obt_as.big_endian);
    if (err) {
        sdl_close_out(sdl);
        return -1;
    }

    obt_as.freq = obt.freq;
    obt_as.nchannels = obt.channels;

    audio_pcm_init_info (&hw->info, &obt_as);
    hw->samples = (spdo->has_buffer_count ? spdo->buffer_count : 4) *
        obt.samples;

    sdl->initialized = 1;
    sdl->exit = 0;
    sdl->enabled = false;
    sdl->silent_frames = 0;
    sdl->suspend_requested = false;
    sdl->sdl_suspended = false;
    audio_rate_start(&sdl->suspend_rate);
    sdl->suspend_bh = qemu_bh_new(sdl_suspend_bh_cb, sdl);
#ifdef CONFIG_DARWIN
    sdl->spec_req = req;
    sdl->spec_req.freq = obt.freq;
    sdl->spec_req.format = obt.format;
    sdl->spec_req.channels = obt.channels;
    sdl->spec_req.samples = obt.samples;
    sdl->reopen_retry_ns = 0;
    sdl->reopen_backoff_ns = 0;
    sdl->reopen_req = NULL;
    if (sdl_silence_suspend_enabled()) {
        /*
         * Defer holding an active CoreAudio AudioQueue until playback is
         * actually enabled, preventing idle sleep assertions before any guest
         * audio starts.
         */
        sdl_close_out(sdl);
    }
#endif
    return 0;
}

static void sdl_enable_out(HWVoiceOut *hw, bool enable)
{
    SDLVoiceOut *sdl = (SDLVoiceOut *)hw;
    SDL_AudioDeviceID devid;

    devid = sdl_lock_out(sdl);
    sdl->silent_frames = 0;
    sdl->suspend_requested = false;
    sdl->sdl_suspended = false;
    sdl->enabled = enable;
    sdl_unlock_out(devid);

    if (enable) {
#ifdef CONFIG_DARWIN
        if (!sdl->devid && !sdl_reopen_out(sdl)) {
            sdl->sdl_suspended = true;
            audio_rate_start(&sdl->suspend_rate);
            return;
        }
#endif
        if (sdl->devid) {
            SDL_PauseAudioDevice(sdl->devid, 0);
        }
    } else {
#ifdef CONFIG_DARWIN
        sdl_abandon_reopen_out(sdl);
#endif
        if (sdl->devid) {
            SDL_PauseAudioDevice(sdl->devid, 1);
        }
#ifdef CONFIG_DARWIN
        if (sdl_silence_suspend_enabled() && sdl->devid) {
            sdl_close_out(sdl);
        }
#endif
    }
}

static void sdl_fini_in(HWVoiceIn *hw)
{
    SDLVoiceIn *sdl = (SDLVoiceIn *)hw;

    sdl_close_in(sdl);
}

static int sdl_init_in(HWVoiceIn *hw, audsettings *as)
{
    SDLVoiceIn *sdl = (SDLVoiceIn *)hw;
    SDL_AudioSpec req, obt;
    int err;
    Audiodev *dev = hw->s->dev;
    AudiodevSdlPerDirectionOptions *spdo = dev->u.sdl.in;
    struct audsettings obt_as;

    req.freq = as->freq;
    req.format = aud_to_sdlfmt(as->fmt);
    req.channels = as->nchannels;
    /* SDL samples are QEMU frames */
    req.samples = audio_buffer_frames(
        qapi_AudiodevSdlPerDirectionOptions_base(spdo), as, 11610);
    req.callback = sdl_callback_in;
    req.userdata = sdl;

    sdl->dev = dev;
    sdl->devid = sdl_open(&req, &obt, 1);
    if (!sdl->devid) {
        return -1;
    }

    err = sdl_to_audfmt(obt.format, &obt_as.fmt, &obt_as.big_endian);
    if (err) {
        sdl_close_in(sdl);
        return -1;
    }

    obt_as.freq = obt.freq;
    obt_as.nchannels = obt.channels;

    audio_pcm_init_info(&hw->info, &obt_as);
    hw->samples = (spdo->has_buffer_count ? spdo->buffer_count : 4) *
        obt.samples;
    hw->size_emul = hw->samples * hw->info.bytes_per_frame;
    hw->buf_emul = g_malloc(hw->size_emul);
    hw->pos_emul = hw->pending_emul = 0;

    sdl->initialized = 1;
    sdl->exit = 0;
    return 0;
}

static void sdl_enable_in(HWVoiceIn *hw, bool enable)
{
    SDLVoiceIn *sdl = (SDLVoiceIn *)hw;

    SDL_PauseAudioDevice(sdl->devid, !enable);
}

static bool audio_sdl_realize(AudioBackend *abe, Audiodev *dev, Error **errp)
{
    if (SDL_InitSubSystem(SDL_INIT_AUDIO)) {
        error_setg(errp, "SDL failed to initialize audio subsystem");
        qapi_free_Audiodev(dev);
        return false;
    }

    return audio_sdl_parent_class->realize(abe, dev, errp);
}

static void audio_sdl_finalize(Object *obj)
{
    SDL_QuitSubSystem(SDL_INIT_AUDIO);
}

static void audio_sdl_class_init(ObjectClass *klass, const void *data)
{
    AudioBackendClass *b = AUDIO_BACKEND_CLASS(klass);
    AudioMixengBackendClass *k = AUDIO_MIXENG_BACKEND_CLASS(klass);

    audio_sdl_parent_class = AUDIO_BACKEND_CLASS(object_class_get_parent(klass));

    b->realize = audio_sdl_realize;
    k->max_voices_out = INT_MAX;
    k->max_voices_in = INT_MAX;
    k->voice_size_out = sizeof(SDLVoiceOut);
    k->voice_size_in = sizeof(SDLVoiceIn);

    k->init_out = sdl_init_out;
    k->fini_out = sdl_fini_out;
    /* wrapper for audio_generic_write */
    k->write = sdl_write;
    /* wrapper for audio_generic_buffer_get_free */
    k->buffer_get_free = sdl_buffer_get_free;
    /* wrapper for audio_generic_get_buffer_out */
    k->get_buffer_out = sdl_get_buffer_out;
    /* wrapper for audio_generic_put_buffer_out */
    k->put_buffer_out = sdl_put_buffer_out;
    k->enable_out = sdl_enable_out;

    k->init_in = sdl_init_in;
    k->fini_in = sdl_fini_in;
    /* wrapper for audio_generic_read */
    k->read = sdl_read;
    /* wrapper for audio_generic_get_buffer_in */
    k->get_buffer_in = sdl_get_buffer_in;
    /* wrapper for audio_generic_put_buffer_in */
    k->put_buffer_in = sdl_put_buffer_in;
    k->enable_in = sdl_enable_in;
}

static const TypeInfo audio_types[] = {
    {
        .name = TYPE_AUDIO_SDL,
        .parent = TYPE_AUDIO_MIXENG_BACKEND,
        .instance_size = sizeof(AudioSdl),
        .class_init = audio_sdl_class_init,
        .instance_finalize = audio_sdl_finalize,
    },
};

DEFINE_TYPES(audio_types)
module_obj(TYPE_AUDIO_SDL);
