/*
 * Red -> Green TDD unit test for:
 *   - commit 544aebd7: CoreAudio silence threshold (1e-6f -> 1.5e-4f) in audio/coreaudio.m
 *     and SDL audio silence auto-suspend in audio/sdlaudio.c
 *   - commit 668397a1: SDL audio 5s bounded open (sdl_open_bounded) and async reopen
 *     (sdl_reopen_out) in audio/sdlaudio.c
 *
 * Compiles and tests the REAL Source/vendor/qemu/audio/coreaudio.m and
 * Source/vendor/qemu/audio/sdlaudio.c directly with mock SDL/CoreAudio HAL hooks.
 */
#include "qemu/osdep.h"
#ifndef CONFIG_DARWIN
#define CONFIG_DARWIN 1
#endif
#ifndef CONFIG_AUDIO_SDL
#define CONFIG_AUDIO_SDL 1
#endif
#include <math.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include <CoreAudio/CoreAudio.h>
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
#include "audio_int.h"
#include "trace.h"

/* ---------------- Mock clock, BH, error_report, QEMU audio stubs ---------------- */

static int64_t mock_now_ns(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000000000LL + (int64_t)ts.tv_nsec;
}

int64_t qemu_clock_get_ns(QEMUClockType type)
{
    (void)type;
    return mock_now_ns();
}

void error_report(const char *fmt, ...)
{
    (void)fmt;
}

void audio_rate_start(RateCtl *rate)
{
    if (rate) {
        rate->start_ticks = mock_now_ns();
        rate->bytes_sent = 0;
        rate->peeked_frames = 0;
    }
}

size_t audio_rate_get_bytes(RateCtl *rate, struct audio_pcm_info *info, size_t bytes_avail)
{
    (void)rate;
    (void)info;
    return bytes_avail;
}

void audio_pcm_init_info(struct audio_pcm_info *info, const struct audsettings *as)
{
    memset(info, 0, sizeof(*info));
    info->af = as->fmt;
    info->freq = as->freq;
    info->nchannels = as->nchannels;
    info->bytes_per_frame = as->nchannels * 2;
}

void audio_pcm_info_clear_buf(struct audio_pcm_info *info, void *buf, int len)
{
    if (buf && info && len > 0) {
        memset(buf, 0, (size_t)len * (size_t)info->bytes_per_frame);
    }
}

size_t audio_generic_buffer_get_free(HWVoiceOut *hw) { (void)hw; return 0; }
void *audio_generic_get_buffer_out(HWVoiceOut *hw, size_t *size) { (void)hw; *size = 0; return NULL; }
size_t audio_generic_put_buffer_out(HWVoiceOut *hw, void *buf, size_t size) { (void)hw; (void)buf; return size; }
size_t audio_generic_write(HWVoiceOut *hw, void *buf, size_t size) { (void)hw; (void)buf; return size; }
size_t audio_generic_read(HWVoiceIn *hw, void *buf, size_t size) { (void)hw; (void)buf; return size; }
void *audio_generic_get_buffer_in(HWVoiceIn *hw, size_t *size) { (void)hw; *size = 0; return NULL; }
void audio_generic_put_buffer_in(HWVoiceIn *hw, void *buf, size_t size) { (void)hw; (void)buf; (void)size; }
void audio_generic_initialize_buffer_out(HWVoiceOut *hw) { (void)hw; }
void audio_generic_initialize_buffer_in(HWVoiceIn *hw) { (void)hw; }

QEMUBH *qemu_bh_new_full(QEMUBHFunc *cb, void *opaque, const char *name, MemReentrancyGuard *reentrancy_guard)
{
    (void)cb; (void)opaque; (void)name; (void)reentrancy_guard;
    return (QEMUBH *)calloc(1, 16);
}
void qemu_bh_schedule(QEMUBH *bh) { (void)bh; }
void qemu_bh_delete(QEMUBH *bh) { free(bh); }

void register_module_init(void (*fn)(void), module_init_type type) { (void)fn; (void)type; }
Type type_register_static(const TypeInfo *info) { (void)info; return NULL; }
ObjectClass *object_class_dynamic_cast_assert(ObjectClass *klass, const char *typename, const char *file, int line, const char *func)
{
    (void)typename; (void)file; (void)line; (void)func;
    return klass;
}
ObjectClass *object_class_get_parent(ObjectClass *klass) { (void)klass; return NULL; }
Object *object_dynamic_cast_assert(Object *obj, const char *typename, const char *file, int line, const char *func)
{
    (void)typename; (void)file; (void)line; (void)func;
    return obj;
}
void error_setg_internal(Error **errp, const char *src, int line, const char *func, const char *fmt, ...)
{
    (void)errp; (void)src; (void)line; (void)func; (void)fmt;
}
void warn_report(const char *fmt, ...) { (void)fmt; }
bool qtest_enabled(void) { return false; }

/* Trace globals */
int trace_events_enabled_count = 0;

/* ---------------- Mock SDL Audio HAL ---------------- */

static pthread_mutex_t g_mock_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t g_mock_cv = PTHREAD_COND_INITIALIZER;
static bool g_mock_stall = false;
static bool g_mock_release = false;
static int g_mock_open_calls = 0;
static int g_mock_close_calls = 0;
static SDL_AudioDeviceID g_mock_last_closed = 0;
static SDL_AudioDeviceID g_mock_next_devid = 42;
static int g_mock_delay_ms = 0;

static SDL_AudioDeviceID mock_SDL_OpenAudioDevice(
    const char *device, int iscapture,
    const SDL_AudioSpec *desired, SDL_AudioSpec *obtained,
    int allowed_changes)
{
    (void)device; (void)iscapture; (void)allowed_changes;
    pthread_mutex_lock(&g_mock_lock);
    g_mock_open_calls++;
    if (g_mock_stall) {
        while (!g_mock_release) {
            pthread_cond_wait(&g_mock_cv, &g_mock_lock);
        }
    } else if (g_mock_delay_ms > 0) {
        int delay = g_mock_delay_ms;
        pthread_mutex_unlock(&g_mock_lock);
        struct timespec ts = { delay / 1000, (long)(delay % 1000) * 1000000L };
        nanosleep(&ts, NULL);
        pthread_mutex_lock(&g_mock_lock);
    }
    SDL_AudioDeviceID id = g_mock_next_devid++;
    if (obtained && desired) {
        *obtained = *desired;
    }
    pthread_mutex_unlock(&g_mock_lock);
    return id;
}

static void mock_SDL_CloseAudioDevice(SDL_AudioDeviceID dev)
{
    pthread_mutex_lock(&g_mock_lock);
    g_mock_close_calls++;
    g_mock_last_closed = dev;
    pthread_cond_broadcast(&g_mock_cv);
    pthread_mutex_unlock(&g_mock_lock);
}

static void mock_SDL_LockAudioDevice(SDL_AudioDeviceID dev) { (void)dev; }
static void mock_SDL_UnlockAudioDevice(SDL_AudioDeviceID dev) { (void)dev; }
static void mock_SDL_PauseAudioDevice(SDL_AudioDeviceID dev, int pause_on) { (void)dev; (void)pause_on; }
static const char *mock_SDL_GetError(void) { return "mock sdl error"; }
static int mock_SDL_InitSubSystem(Uint32 flags) { (void)flags; return 0; }
static void mock_SDL_QuitSubSystem(Uint32 flags) { (void)flags; }
static int mock_SDL_GetNumAudioDevices(int iscapture) { (void)iscapture; return 1; }
static const char *mock_SDL_GetAudioDeviceName(int index, int iscapture) { (void)index; (void)iscapture; return "MockDevice"; }

/* Interpose SDL audio calls inside sdlaudio.c */
#define SDL_OpenAudioDevice    mock_SDL_OpenAudioDevice
#define SDL_CloseAudioDevice   mock_SDL_CloseAudioDevice
#define SDL_LockAudioDevice    mock_SDL_LockAudioDevice
#define SDL_UnlockAudioDevice  mock_SDL_UnlockAudioDevice
#define SDL_PauseAudioDevice   mock_SDL_PauseAudioDevice
#define SDL_GetError           mock_SDL_GetError
#define SDL_InitSubSystem      mock_SDL_InitSubSystem
#define SDL_QuitSubSystem      mock_SDL_QuitSubSystem
#define SDL_GetNumAudioDevices mock_SDL_GetNumAudioDevices
#define SDL_GetAudioDeviceName mock_SDL_GetAudioDeviceName

/* Include REAL QEMU audio drivers directly (avoiding static audio_types symbol collision) */
#undef DEFINE_TYPES
#define DEFINE_TYPES(x)
#define audio_types coreaudio_audio_types
#include "../vendor/qemu/audio/coreaudio.m"
#undef audio_types

#define audio_types sdl_audio_types
#include "../vendor/qemu/audio/sdlaudio.c"
#undef audio_types

/* ---------------- Watchdog helper to avoid infinite hang on unpatched sdlaudio.c ---------------- */

typedef struct WatchdogArgs {
    int release_after_ms;
    bool fired;
} WatchdogArgs;

static void *watchdog_thread_fn(void *arg)
{
    WatchdogArgs *w = (WatchdogArgs *)arg;
    struct timespec ts = {
        w->release_after_ms / 1000,
        (long)(w->release_after_ms % 1000) * 1000000L
    };
    nanosleep(&ts, NULL);
    pthread_mutex_lock(&g_mock_lock);
    w->fired = true;
    g_mock_release = true;
    pthread_cond_broadcast(&g_mock_cv);
    pthread_mutex_unlock(&g_mock_lock);
    return NULL;
}

int main(void)
{
    int failures = 0;

    /* === Test 1: CoreAudio silence threshold against Windows WASAPI 16-bit +-2 LSB TPDF dither === */
    {
        /* Realistic Windows Audio Engine (WASAPI/AudioDG) 16-bit +-1..2 LSB TPDF dither:
         * 2 / 32768.0f = 6.103515625e-5f */
        float wasapi_dither[64];
        for (int i = 0; i < 64; i++) {
            float sign = (i & 1) ? 1.0f : -1.0f;
            float lsb = (i % 3 == 0) ? 2.0f : 1.0f;
            wasapi_dither[i] = sign * (lsb / 32768.0f);
        }
        bool dither_audible = coreaudio_pcm_f32_is_audible(wasapi_dither, sizeof(wasapi_dither));

        float real_audio[64];
        for (int i = 0; i < 64; i++) {
            real_audio[i] = 5.0e-4f * sinf((float)i * 0.25f);
        }
        bool tone_audible = coreaudio_pcm_f32_is_audible(real_audio, sizeof(real_audio));

        printf("[CoreAudio silence] COREAUDIO_SILENCE_EPSILON=%.6g, wasapi_2lsb_dither(6.1e-5f) audible=%d (expect 0), real_tone(5e-4f) audible=%d (expect 1)\n",
               (double)COREAUDIO_SILENCE_EPSILON, (int)dither_audible, (int)tone_audible);

        if (dither_audible) {
            printf("FAIL: coreaudio.m misclassifies Windows WASAPI +-2 LSB TPDF dither (6.1e-5f) as audible (epsilon=%.6g)\n",
                   (double)COREAUDIO_SILENCE_EPSILON);
            failures++;
        }
        if (!tone_audible) {
            printf("FAIL: coreaudio.m failed to wake on 5e-4f audible signal\n");
            failures++;
        }
    }

    /* === Test 2: SDL audio silence auto-suspend threshold (544aebd7) === */
#ifdef SDL_AUDIO_SILENCE_EPSILON_F32
    {
        struct audio_pcm_info info_s16 = { .af = AUDIO_FORMAT_S16, .swap_endianness = false };
        int16_t dither_s16[32];
        for (int i = 0; i < 32; i++) {
            dither_s16[i] = (i & 1) ? 2 : -2;
        }
        int16_t tone_s16[32] = { 0, 0, 32, -32 };
        bool s16_dither = sdl_pcm_is_audible(&info_s16, dither_s16, sizeof(dither_s16));
        bool s16_tone = sdl_pcm_is_audible(&info_s16, tone_s16, sizeof(tone_s16));
        printf("[SDL silence] S16 +-2 LSB audible=%d (expect 0), +-32 audible=%d (expect 1)\n",
               (int)s16_dither, (int)s16_tone);
        if (s16_dither || !s16_tone) {
            printf("FAIL: sdl_pcm_is_audible S16 check failed\n");
            failures++;
        }
    }
#else
    printf("FAIL: sdlaudio.c missing silence auto-suspend (SDL_AUDIO_SILENCE_EPSILON_F32 not defined)\n");
    failures++;
#endif

    /* === Test 3: SDL bounded open returns within ~5s on wedged mock SDL_OpenAudioDevice (668397a1) === */
    {
        SDL_AudioSpec req, obt;
        memset(&req, 0, sizeof(req));
        memset(&obt, 0, sizeof(obt));
        req.freq = 48000;
        req.format = AUDIO_S16LSB;
        req.channels = 2;
        req.samples = 1024;

        pthread_mutex_lock(&g_mock_lock);
        g_mock_stall = true;
        g_mock_release = false;
        g_mock_open_calls = 0;
        g_mock_close_calls = 0;
        g_mock_last_closed = 0;
        g_mock_next_devid = 77;
        pthread_mutex_unlock(&g_mock_lock);

        /* Watchdog unblocks the wedged mock after 6500ms so an unpatched synchronous
         * sdl_open() fails cleanly instead of hanging the test forever. */
        WatchdogArgs wd = { .release_after_ms = 6500, .fired = false };
        pthread_t wd_tid;
        pthread_create(&wd_tid, NULL, watchdog_thread_fn, &wd);

        int64_t t0 = mock_now_ns();
        SDL_AudioDeviceID devid = sdl_open(&req, &obt, 0);
        int64_t elapsed_ms = (mock_now_ns() - t0) / 1000000LL;
        bool timed_out_before_watchdog = (devid == 0 && !wd.fired);

        printf("[SDL bounded open] sdl_open() returned devid=%u in %lld ms (watchdog_fired=%d)\n",
               (unsigned)devid, (long long)elapsed_ms, (int)wd.fired);

        if (devid != 0 || elapsed_ms >= 6000 || wd.fired) {
            printf("FAIL: sdl_open() blocked synchronously past 5s deadline (devid=%u, elapsed=%lldms, watchdog=%d)\n",
                   (unsigned)devid, (long long)elapsed_ms, (int)wd.fired);
            failures++;
        }

        /* Wait for watchdog to release the late thread and verify abandoned device cleanup */
        pthread_join(wd_tid, NULL);

        if (timed_out_before_watchdog) {
            /* Wait up to 1s for abandoned thread to call SDL_CloseAudioDevice(77) */
            struct timespec ts = { 0, 50000000L }; /* 50ms */
            for (int i = 0; i < 20; i++) {
                pthread_mutex_lock(&g_mock_lock);
                int closed = g_mock_close_calls;
                pthread_mutex_unlock(&g_mock_lock);
                if (closed > 0) {
                    break;
                }
                nanosleep(&ts, NULL);
            }
            pthread_mutex_lock(&g_mock_lock);
            int closed = g_mock_close_calls;
            SDL_AudioDeviceID last_closed = g_mock_last_closed;
            pthread_mutex_unlock(&g_mock_lock);
            printf("[SDL abandoned cleanup] close_calls=%d, last_closed=%u (expect 1, 77)\n",
                   closed, (unsigned)last_closed);
            if (closed != 1 || last_closed != 77) {
                printf("FAIL: abandoned sdl_open_thread did not close late devid=77\n");
                failures++;
            }
        }
    }

    /* === Test 4: SDL async reopen does not block BQL for 5s (668397a1) === */
#ifdef SDL_REOPEN_WAIT_MS
    {
        SDLVoiceOut voice;
        memset(&voice, 0, sizeof(voice));
        voice.spec_req.freq = 48000;
        voice.spec_req.format = AUDIO_S16LSB;
        voice.spec_req.channels = 2;
        voice.spec_req.samples = 1024;

        /* Ensure previous thread cleared in-flight counter */
        for (int i = 0; i < 40 && qatomic_read(&sdl_open_in_flight[0]) != 0; i++) {
            struct timespec ts = { 0, 25000000L };
            nanosleep(&ts, NULL);
        }

        pthread_mutex_lock(&g_mock_lock);
        g_mock_stall = true;
        g_mock_release = false;
        g_mock_next_devid = 99;
        pthread_mutex_unlock(&g_mock_lock);

        /* First call should wait ~SDL_REOPEN_WAIT_MS (200ms) and return false without 5s stall */
        int64_t t0 = mock_now_ns();
        bool ok1 = sdl_reopen_out(&voice);
        int64_t dt1 = (mock_now_ns() - t0) / 1000000LL;

        /* Second call should poll non-blockingly (<50ms) and return false */
        int64_t t1 = mock_now_ns();
        bool ok2 = sdl_reopen_out(&voice);
        int64_t dt2 = (mock_now_ns() - t1) / 1000000LL;

        /* Now unblock CoreAudio mock -> third call should claim devid=99 immediately */
        pthread_mutex_lock(&g_mock_lock);
        g_mock_release = true;
        pthread_cond_broadcast(&g_mock_cv);
        pthread_mutex_unlock(&g_mock_lock);

        bool ok3 = false;
        for (int i = 0; i < 40 && !ok3; i++) {
            ok3 = sdl_reopen_out(&voice);
            if (!ok3) {
                struct timespec ts = { 0, 10000000L };
                nanosleep(&ts, NULL);
            }
        }

        printf("[SDL async reopen] call1=(ok=%d, %lldms), call2=(ok=%d, %lldms), call3=(ok=%d, devid=%u)\n",
               (int)ok1, (long long)dt1, (int)ok2, (long long)dt2, (int)ok3, (unsigned)voice.devid);

        if (ok1 || dt1 > 1000 || ok2 || dt2 > 100 || !ok3 || voice.devid != 99) {
            printf("FAIL: sdl_reopen_out async reopen behavior mismatch\n");
            failures++;
        }
    }
#else
    printf("FAIL: sdlaudio.c missing async reopen (SDL_REOPEN_WAIT_MS not defined)\n");
    failures++;
#endif

    if (failures > 0) {
        printf("RESULT: FAIL (%d failures)\n", failures);
        return 1;
    }
    printf("RESULT: PASS (CoreAudio 1.5e-4f silence threshold + SDL silence-suspend + 5s bounded open + async reopen)\n");
    return 0;
}
