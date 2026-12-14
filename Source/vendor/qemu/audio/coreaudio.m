/*
 * QEMU OS X CoreAudio audio driver
 *
 * Copyright (c) 2005 Mike Kronenberg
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
#include <CoreAudio/CoreAudio.h>
#include <math.h>
#include <pthread.h>            /* pthread_X */

#include "qemu/main-loop.h"
#include "qemu/module.h"
#include "qemu/error-report.h"
#include "qemu/audio.h"
#include "qom/object.h"
#include "audio_int.h"

/*
 * Threshold (~-76.5 dBFS, ~5 LSB at 16-bit PCM) clears Windows Audio Engine
 * (WASAPI/AudioDG) 16-bit +/-1..2 LSB TPDF dither (~3.05e-5..6.1e-5) while
 * waking instantaneously on any real audio signal.
 */
#define COREAUDIO_SILENCE_EPSILON       1.5e-4f
#define COREAUDIO_SILENCE_SUSPEND_MS    500u

#define TYPE_AUDIO_COREAUDIO "audio-coreaudio"
OBJECT_DECLARE_SIMPLE_TYPE(AudioCoreaudio, AUDIO_COREAUDIO)

struct AudioCoreaudio {
    AudioMixengBackend parent_obj;
};

typedef struct coreaudioVoiceOut {
    HWVoiceOut hw;
    pthread_mutex_t buf_mutex;
    AudioDeviceID device_id;
    int frame_size_setting;
    uint32_t buffer_count;
    UInt32 device_frame_size;
    AudioDeviceIOProcID ioprocid;
    bool enabled;
    QEMUBH *suspend_bh;
    uint64_t silent_frames;
    bool suspend_requested;
    bool coreaudio_suspended;
    RateCtl suspend_rate;
} CoreaudioVoiceOut;

static void update_out_device_playback_state(CoreaudioVoiceOut *core);

static bool coreaudio_silence_suspend_enabled(void)
{
    static int cached = -1;

    if (unlikely(cached < 0)) {
        const char *env = getenv("QEMU_AUDIO_SILENCE_SUSPEND");
        if (env == NULL) {
            env = getenv("QEMU_COREAUDIO_SILENCE_SUSPEND");
        }
        cached = (env == NULL || strcmp(env, "0") != 0) ? 1 : 0;
    }
    return cached != 0;
}

static bool coreaudio_pcm_f32_is_audible(const void *buf, size_t bytes)
{
    const float *samples = (const float *)buf;
    size_t count = bytes / sizeof(float);

    for (size_t i = 0; i < count; i++) {
        if (fabsf(samples[i]) > COREAUDIO_SILENCE_EPSILON) {
            return true;
        }
    }
    return false;
}

static const AudioObjectPropertyAddress voice_out_addr = {
    kAudioHardwarePropertyDefaultOutputDevice,
    kAudioObjectPropertyScopeGlobal,
    kAudioObjectPropertyElementMain
};

static OSStatus coreaudio_get_voice_out(AudioDeviceID *id)
{
    UInt32 size = sizeof(*id);

    return AudioObjectGetPropertyData(kAudioObjectSystemObject,
                                      &voice_out_addr,
                                      0,
                                      NULL,
                                      &size,
                                      id);
}

static OSStatus coreaudio_get_out_framesizerange(AudioDeviceID id,
                                                 AudioValueRange *framerange)
{
    UInt32 size = sizeof(*framerange);
    AudioObjectPropertyAddress addr = {
        kAudioDevicePropertyBufferFrameSizeRange,
        kAudioDevicePropertyScopeOutput,
        kAudioObjectPropertyElementMain
    };

    return AudioObjectGetPropertyData(id,
                                      &addr,
                                      0,
                                      NULL,
                                      &size,
                                      framerange);
}

static OSStatus coreaudio_get_out_framesize(AudioDeviceID id, UInt32 *framesize)
{
    UInt32 size = sizeof(*framesize);
    AudioObjectPropertyAddress addr = {
        kAudioDevicePropertyBufferFrameSize,
        kAudioDevicePropertyScopeOutput,
        kAudioObjectPropertyElementMain
    };

    return AudioObjectGetPropertyData(id,
                                      &addr,
                                      0,
                                      NULL,
                                      &size,
                                      framesize);
}

static OSStatus coreaudio_set_out_framesize(AudioDeviceID id, UInt32 *framesize)
{
    UInt32 size = sizeof(*framesize);
    AudioObjectPropertyAddress addr = {
        kAudioDevicePropertyBufferFrameSize,
        kAudioDevicePropertyScopeOutput,
        kAudioObjectPropertyElementMain
    };

    return AudioObjectSetPropertyData(id,
                                      &addr,
                                      0,
                                      NULL,
                                      size,
                                      framesize);
}

static OSStatus coreaudio_set_out_streamformat(AudioDeviceID id,
                                               AudioStreamBasicDescription *d)
{
    UInt32 size = sizeof(*d);
    AudioObjectPropertyAddress addr = {
        kAudioDevicePropertyStreamFormat,
        kAudioDevicePropertyScopeOutput,
        kAudioObjectPropertyElementMain
    };

    return AudioObjectSetPropertyData(id,
                                      &addr,
                                      0,
                                      NULL,
                                      size,
                                      d);
}

static OSStatus coreaudio_get_out_isrunning(AudioDeviceID id, UInt32 *result)
{
    UInt32 size = sizeof(*result);
    AudioObjectPropertyAddress addr = {
        kAudioDevicePropertyDeviceIsRunning,
        kAudioDevicePropertyScopeOutput,
        kAudioObjectPropertyElementMain
    };

    return AudioObjectGetPropertyData(id,
                                      &addr,
                                      0,
                                      NULL,
                                      &size,
                                      result);
}

static void coreaudio_logstatus(OSStatus status)
{
    const char *str = "BUG";

    switch (status) {
    case kAudioHardwareNoError:
        str = "kAudioHardwareNoError";
        break;

    case kAudioHardwareNotRunningError:
        str = "kAudioHardwareNotRunningError";
        break;

    case kAudioHardwareUnspecifiedError:
        str = "kAudioHardwareUnspecifiedError";
        break;

    case kAudioHardwareUnknownPropertyError:
        str = "kAudioHardwareUnknownPropertyError";
        break;

    case kAudioHardwareBadPropertySizeError:
        str = "kAudioHardwareBadPropertySizeError";
        break;

    case kAudioHardwareIllegalOperationError:
        str = "kAudioHardwareIllegalOperationError";
        break;

    case kAudioHardwareBadDeviceError:
        str = "kAudioHardwareBadDeviceError";
        break;

    case kAudioHardwareBadStreamError:
        str = "kAudioHardwareBadStreamError";
        break;

    case kAudioHardwareUnsupportedOperationError:
        str = "kAudioHardwareUnsupportedOperationError";
        break;

    case kAudioDeviceUnsupportedFormatError:
        str = "kAudioDeviceUnsupportedFormatError";
        break;

    case kAudioDevicePermissionsError:
        str = "kAudioDevicePermissionsError";
        break;

    default:
        error_printf(" Reason: status code %" PRId32, (int32_t)status);
        return;
    }

    error_printf(" Reason: %s", str);
}

static void G_GNUC_PRINTF(2, 3) coreaudio_logerr(OSStatus status,
                                                const char *fmt, ...)
{
    va_list ap;

    error_printf("coreaudio: ");
    va_start(ap, fmt);
    error_vprintf(fmt, ap);
    va_end(ap);
    coreaudio_logstatus(status);
    error_printf("\n");
}

static void G_GNUC_PRINTF(3, 4) coreaudio_logerr2(OSStatus status,
                                                  const char *typ,
                                                  const char *fmt, ...)
{
    va_list ap;

    error_printf("coreaudio: Could not initialize %s: ", typ);
    va_start(ap, fmt);
    error_vprintf(fmt, ap);
    va_end(ap);
    coreaudio_logstatus(status);
    error_printf("\n");
}

#define coreaudio_playback_logerr(status, ...) \
    coreaudio_logerr2(status, "playback", __VA_ARGS__)

static int coreaudio_voice_out_buf_lock(CoreaudioVoiceOut *core,
                                        const char *fn_name)
{
    int err;

    err = pthread_mutex_lock(&core->buf_mutex);
    if (err) {
        error_report("coreaudio: Could not lock voice for %s: %s",
                     fn_name, strerror(err));
        return -1;
    }
    return 0;
}

static int coreaudio_voice_out_buf_unlock(CoreaudioVoiceOut *core,
                                          const char *fn_name)
{
    int err;

    err = pthread_mutex_unlock(&core->buf_mutex);
    if (err) {
        error_report("coreaudio: Could not unlock voice for %s: %s",
                     fn_name, strerror(err));
        return -1;
    }
    return 0;
}

static size_t coreaudio_buffer_get_free(HWVoiceOut *hw)
{
    CoreaudioVoiceOut *core = (CoreaudioVoiceOut *)hw;
    size_t ret;

    if (coreaudio_voice_out_buf_lock(core, "coreaudio_buffer_get_free")) {
        return 0;
    }

    /*
     * While CoreAudio is silence-suspended, out_device_ioproc is stopped; pace
     * virtual consumption of queued silent bytes at the hardware sample rate so
     * HDA never overruns and future audible PCM continues flowing into
     * coreaudio_put_buffer_out() to wake playback instantaneously.
     */
    if (core->coreaudio_suspended && hw->pending_emul > 0) {
        size_t drain = audio_rate_get_bytes(&core->suspend_rate, &hw->info,
                                            hw->pending_emul);
        hw->pending_emul -= drain;
    }

    ret = audio_generic_buffer_get_free(hw);

    coreaudio_voice_out_buf_unlock(core, "coreaudio_buffer_get_free");
    return ret;
}

static void *coreaudio_get_buffer_out(HWVoiceOut *hw, size_t *size)
{
    CoreaudioVoiceOut *core = (CoreaudioVoiceOut *)hw;
    void *ret;

    if (coreaudio_voice_out_buf_lock(core, "coreaudio_get_buffer_out")) {
        return 0;
    }

    ret = audio_generic_get_buffer_out(hw, size);

    coreaudio_voice_out_buf_unlock(core, "coreaudio_get_buffer_out");
    return ret;
}

static size_t coreaudio_put_buffer_out(HWVoiceOut *hw, void *buf, size_t size)
{
    CoreaudioVoiceOut *core = (CoreaudioVoiceOut *)hw;
    size_t ret;
    bool need_resume = false;

    if (coreaudio_voice_out_buf_lock(core, "coreaudio_put_buffer_out")) {
        return 0;
    }

    ret = audio_generic_put_buffer_out(hw, buf, size);

    if ((core->coreaudio_suspended || core->suspend_requested) &&
        ret > 0 && coreaudio_pcm_f32_is_audible(buf, ret)) {
        core->silent_frames = 0;
        core->suspend_requested = false;
        if (core->coreaudio_suspended) {
            core->coreaudio_suspended = false;
            /* Drop any buffered leading silence so audible playback starts with zero delay. */
            hw->pending_emul = ret;
            need_resume = true;
        }
    }

    coreaudio_voice_out_buf_unlock(core, "coreaudio_put_buffer_out");

    /* Never invoke CoreAudio HAL APIs while holding buf_mutex (HALB_Mutex lock order). */
    if (need_resume && core->enabled && core->device_id != kAudioDeviceUnknown) {
        update_out_device_playback_state(core);
    }

    return ret;
}

static size_t coreaudio_write(HWVoiceOut *hw, void *buf, size_t size)
{
    /*
     * audio_generic_write() routes through buffer_get_free / get_buffer_out /
     * put_buffer_out, each of which manages buf_mutex and wakes suspended
     * playback on audible PCM.
     */
    return audio_generic_write(hw, buf, size);
}

/*
 * Main-loop BH scheduled by out_device_ioproc after 500 ms of pure silence /
 * underrun. Calling AudioDeviceStop() here (never inside out_device_ioproc and
 * never while holding buf_mutex) avoids HALB_Mutex deadlock and lets coreaudiod
 * and the Apple Silicon audio DSP/amp rails power down completely.
 */
static void coreaudio_suspend_bh_cb(void *opaque)
{
    CoreaudioVoiceOut *core = opaque;
    bool should_suspend;

    if (coreaudio_voice_out_buf_lock(core, "coreaudio_suspend_bh_cb")) {
        return;
    }

    should_suspend = core->suspend_requested && core->enabled &&
                     !core->coreaudio_suspended &&
                     core->device_id != kAudioDeviceUnknown &&
                     core->ioprocid != NULL;
    if (should_suspend) {
        core->suspend_requested = false;
        core->coreaudio_suspended = true;
    }

    coreaudio_voice_out_buf_unlock(core, "coreaudio_suspend_bh_cb");

    if (!should_suspend) {
        return;
    }

    update_out_device_playback_state(core);

    if (!coreaudio_voice_out_buf_lock(core, "coreaudio_suspend_bh_cb(post)")) {
        if (core->coreaudio_suspended) {
            core->hw.pending_emul = 0;
            core->hw.pos_emul = 0;
            audio_rate_start(&core->suspend_rate);
        }
        coreaudio_voice_out_buf_unlock(core, "coreaudio_suspend_bh_cb(post)");
    }
}

/*
 * callback to feed audiooutput buffer. called without BQL.
 * allowed to lock "buf_mutex", but disallowed to have any other locks.
 */
static OSStatus out_device_ioproc(
    AudioDeviceID inDevice,
    const AudioTimeStamp *inNow,
    const AudioBufferList *inInputData,
    const AudioTimeStamp *inInputTime,
    AudioBufferList *outOutputData,
    const AudioTimeStamp *inOutputTime,
    void *hwptr)
{
    UInt32 frame_size, pending_frames;
    void *out = outOutputData->mBuffers[0].mData;
    size_t out_cap = outOutputData->mBuffers[0].mDataByteSize;
    HWVoiceOut *hw = hwptr;
    CoreaudioVoiceOut *core = hwptr;
    size_t len;
    bool audible = false;

    if (coreaudio_voice_out_buf_lock(core, "out_device_ioproc")) {
        inInputTime = 0;
        return 0;
    }

    if (inDevice != core->device_id) {
        coreaudio_voice_out_buf_unlock(core, "out_device_ioproc(old device)");
        return 0;
    }

    if (core->coreaudio_suspended) {
        if (out && out_cap) {
            memset(out, 0, out_cap);
        }
        coreaudio_voice_out_buf_unlock(core, "out_device_ioproc(suspended)");
        return 0;
    }

    frame_size = core->device_frame_size;
    len = frame_size * hw->info.bytes_per_frame;
    pending_frames = hw->pending_emul / hw->info.bytes_per_frame;

    /* if there are not enough samples, zero-fill cleanly and count as silence */
    if (pending_frames < frame_size) {
        size_t zero_len = MIN(len, out_cap);
        if (out && zero_len) {
            memset(out, 0, zero_len);
        }
        inInputTime = 0;
        audible = false;
    } else {
        uint8_t *out_start = out;
        uint8_t *out_cur = out;
        size_t rem = len;

        while (rem) {
            size_t write_len, start;

            start = audio_ring_posb(hw->pos_emul, hw->pending_emul, hw->size_emul);
            assert(start < hw->size_emul);

            write_len = MIN(MIN(hw->pending_emul, rem),
                            hw->size_emul - start);

            memcpy(out_cur, (uint8_t *)hw->buf_emul + start, write_len);
            hw->pending_emul -= write_len;
            rem -= write_len;
            out_cur += write_len;
        }
        audible = coreaudio_pcm_f32_is_audible(out_start, len);
    }

    if (audible) {
        core->silent_frames = 0;
        core->suspend_requested = false;
    } else if (coreaudio_silence_suspend_enabled() &&
               core->enabled && !core->coreaudio_suspended) {
        uint64_t threshold_frames = hw->info.freq > 0 ?
            ((uint64_t)hw->info.freq * COREAUDIO_SILENCE_SUSPEND_MS / 1000u) :
            24000u;
        core->silent_frames += frame_size;
        if (core->silent_frames >= threshold_frames &&
            !core->suspend_requested && core->suspend_bh) {
            core->suspend_requested = true;
            qemu_bh_schedule(core->suspend_bh);
        }
    }

    coreaudio_voice_out_buf_unlock(core, "out_device_ioproc");
    return 0;
}

static OSStatus init_out_device(CoreaudioVoiceOut *core)
{
    AudioDeviceID device_id;
    AudioDeviceIOProcID ioprocid;
    AudioValueRange value_range;
    OSStatus status;
    UInt32 device_frame_size;

    AudioStreamBasicDescription stream_basic_description = {
        .mBitsPerChannel = audio_format_bits(core->hw.info.af),
        .mBytesPerFrame = core->hw.info.bytes_per_frame,
        .mBytesPerPacket = core->hw.info.bytes_per_frame,
        .mChannelsPerFrame = core->hw.info.nchannels,
        .mFormatFlags = kLinearPCMFormatFlagIsFloat,
        .mFormatID = kAudioFormatLinearPCM,
        .mFramesPerPacket = 1,
        .mSampleRate = core->hw.info.freq
    };

    status = coreaudio_get_voice_out(&device_id);
    if (status != kAudioHardwareNoError) {
        coreaudio_playback_logerr(status,
                                  "Could not get default output device");
        return status;
    }
    if (device_id == kAudioDeviceUnknown) {
        error_report("coreaudio: Could not initialize playback: "
                     "Unknown audio device");
        return status;
    }

    /* get minimum and maximum buffer frame sizes */
    status = coreaudio_get_out_framesizerange(device_id, &value_range);
    if (status == kAudioHardwareBadObjectError) {
        return 0;
    }
    if (status != kAudioHardwareNoError) {
        coreaudio_playback_logerr(status,
                                  "Could not get device buffer frame range");
        return status;
    }

    if (value_range.mMinimum > core->frame_size_setting) {
        device_frame_size = value_range.mMinimum;
        warn_report("coreaudio: Upsizing buffer frames to %f",
                    value_range.mMinimum);
    } else if (value_range.mMaximum < core->frame_size_setting) {
        device_frame_size = value_range.mMaximum;
        warn_report("coreaudio: Downsizing buffer frames to %f",
                    value_range.mMaximum);
    } else {
        device_frame_size = core->frame_size_setting;
    }

    /* set Buffer Frame Size */
    status = coreaudio_set_out_framesize(device_id, &device_frame_size);
    if (status == kAudioHardwareBadObjectError) {
        return 0;
    }
    if (status != kAudioHardwareNoError) {
        coreaudio_playback_logerr(status,
                                  "Could not set device buffer frame size %" PRIu32,
                                  (uint32_t)device_frame_size);
        return status;
    }

    /* get Buffer Frame Size */
    status = coreaudio_get_out_framesize(device_id, &device_frame_size);
    if (status == kAudioHardwareBadObjectError) {
        return 0;
    }
    if (status != kAudioHardwareNoError) {
        coreaudio_playback_logerr(status,
                                  "Could not get device buffer frame size");
        return status;
    }

    /* set Samplerate */
    status = coreaudio_set_out_streamformat(device_id,
                                            &stream_basic_description);
    if (status == kAudioHardwareBadObjectError) {
        return 0;
    }
    if (status != kAudioHardwareNoError) {
        coreaudio_playback_logerr(status,
                                  "Could not set samplerate %lf",
                                  stream_basic_description.mSampleRate);
        return status;
    }

    /*
     * set Callback.
     *
     * On macOS 11.3.1, Core Audio calls AudioDeviceIOProc after calling an
     * internal function named HALB_Mutex::Lock(), which locks a mutex in
     * HALB_IOThread::Entry(void*). HALB_Mutex::Lock() is also called in
     * AudioObjectGetPropertyData, which is called by coreaudio driver.
     * Therefore, the specified callback must be designed to avoid a deadlock
     * with the callers of AudioObjectGetPropertyData.
     */
    ioprocid = NULL;
    status = AudioDeviceCreateIOProcID(device_id,
                                       out_device_ioproc,
                                       &core->hw,
                                       &ioprocid);
    if (status == kAudioHardwareBadDeviceError) {
        return 0;
    }
    if (status != kAudioHardwareNoError || ioprocid == NULL) {
        coreaudio_playback_logerr(status, "Could not set IOProc");
        return status;
    }

    core->device_id = device_id;
    core->device_frame_size = device_frame_size;
    core->hw.samples = core->buffer_count * core->device_frame_size;
    audio_generic_initialize_buffer_out(&core->hw);
    core->ioprocid = ioprocid;
    core->silent_frames = 0;
    core->suspend_requested = false;
    if (core->coreaudio_suspended) {
        audio_rate_start(&core->suspend_rate);
    }

    return 0;
}

static void fini_out_device(CoreaudioVoiceOut *core)
{
    OSStatus status;
    UInt32 isrunning;

    /* stop playback */
    status = coreaudio_get_out_isrunning(core->device_id, &isrunning);
    if (status != kAudioHardwareBadObjectError) {
        if (status != kAudioHardwareNoError) {
            coreaudio_logerr(status,
                             "Could not determine whether device is playing");
        }

        if (isrunning) {
            status = AudioDeviceStop(core->device_id, core->ioprocid);
            if (status != kAudioHardwareBadDeviceError && status != kAudioHardwareNoError) {
                coreaudio_logerr(status, "Could not stop playback");
            }
        }
    }

    /* remove callback */
    status = AudioDeviceDestroyIOProcID(core->device_id,
                                        core->ioprocid);
    if (status != kAudioHardwareBadDeviceError && status != kAudioHardwareNoError) {
        coreaudio_logerr(status, "Could not remove IOProc");
    }
    core->device_id = kAudioDeviceUnknown;
}

static void update_out_device_playback_state(CoreaudioVoiceOut *core)
{
    OSStatus status;
    UInt32 isrunning;

    status = coreaudio_get_out_isrunning(core->device_id, &isrunning);
    if (status != kAudioHardwareNoError) {
        if (status != kAudioHardwareBadObjectError) {
            coreaudio_logerr(status,
                             "Could not determine whether device is playing");
        }

        return;
    }

    if (core->enabled && !core->coreaudio_suspended) {
        /* start playback */
        if (!isrunning) {
            status = AudioDeviceStart(core->device_id, core->ioprocid);
            if (status != kAudioHardwareBadDeviceError && status != kAudioHardwareNoError) {
                coreaudio_logerr(status, "Could not resume playback");
            }
        }
    } else {
        /* stop playback */
        if (isrunning) {
            status = AudioDeviceStop(core->device_id,
                                     core->ioprocid);
            if (status != kAudioHardwareBadDeviceError && status != kAudioHardwareNoError) {
                coreaudio_logerr(status, "Could not pause playback");
            }
        }
    }
}

/* called without BQL. */
static OSStatus handle_voice_out_change(
    AudioObjectID in_object_id,
    UInt32 in_number_addresses,
    const AudioObjectPropertyAddress *in_addresses,
    void *in_client_data)
{
    CoreaudioVoiceOut *core = in_client_data;

    bql_lock();

    if (core->device_id) {
        fini_out_device(core);
    }

    init_out_device(core);

    if (core->device_id) {
        update_out_device_playback_state(core);
    }

    bql_unlock();
    return 0;
}

static int coreaudio_init_out(HWVoiceOut *hw, struct audsettings *as)
{
    OSStatus status;
    CoreaudioVoiceOut *core = (CoreaudioVoiceOut *)hw;
    int err;
    Audiodev *dev = hw->s->dev;
    AudiodevCoreaudioPerDirectionOptions *cpdo = dev->u.coreaudio.out;
    struct audsettings obt_as;

    /* create mutex */
    err = pthread_mutex_init(&core->buf_mutex, NULL);
    if (err) {
        error_report("coreaudio: Could not create mutex: %s", strerror(err));
        return -1;
    }

    core->suspend_bh = qemu_bh_new(coreaudio_suspend_bh_cb, core);
    core->silent_frames = 0;
    core->suspend_requested = false;
    core->coreaudio_suspended = false;
    audio_rate_start(&core->suspend_rate);

    obt_as = *as;
    as = &obt_as;
    as->fmt = AUDIO_FORMAT_F32;
    audio_pcm_init_info(&hw->info, as);

    core->frame_size_setting = audio_buffer_frames(
        qapi_AudiodevCoreaudioPerDirectionOptions_base(cpdo), as, 11610);

    core->buffer_count = cpdo->has_buffer_count ? cpdo->buffer_count : 4;

    status = AudioObjectAddPropertyListener(kAudioObjectSystemObject,
                                            &voice_out_addr,
                                            handle_voice_out_change,
                                            core);
    if (status != kAudioHardwareNoError) {
        coreaudio_playback_logerr(status,
                                  "Could not listen to voice property change");
        qemu_bh_delete(core->suspend_bh);
        core->suspend_bh = NULL;
        return -1;
    }

    if (init_out_device(core)) {
        status = AudioObjectRemovePropertyListener(kAudioObjectSystemObject,
                                                   &voice_out_addr,
                                                   handle_voice_out_change,
                                                   core);
        if (status != kAudioHardwareNoError) {
            coreaudio_playback_logerr(status,
                                      "Could not remove voice property change listener");
        }
        qemu_bh_delete(core->suspend_bh);
        core->suspend_bh = NULL;
        return -1;
    }

    return 0;
}

static void coreaudio_fini_out (HWVoiceOut *hw)
{
    OSStatus status;
    int err;
    CoreaudioVoiceOut *core = (CoreaudioVoiceOut *)hw;

    status = AudioObjectRemovePropertyListener(kAudioObjectSystemObject,
                                               &voice_out_addr,
                                               handle_voice_out_change,
                                               core);
    if (status != kAudioHardwareNoError) {
        coreaudio_logerr(status, "Could not remove voice property change listener");
    }

    fini_out_device(core);

    if (core->suspend_bh) {
        qemu_bh_delete(core->suspend_bh);
        core->suspend_bh = NULL;
    }

    /* destroy mutex */
    err = pthread_mutex_destroy(&core->buf_mutex);
    if (err) {
        error_report("coreaudio: Could not destroy mutex: %s", strerror(err));
    }
}

static void coreaudio_enable_out(HWVoiceOut *hw, bool enable)
{
    CoreaudioVoiceOut *core = (CoreaudioVoiceOut *)hw;

    if (!coreaudio_voice_out_buf_lock(core, "coreaudio_enable_out")) {
        core->silent_frames = 0;
        core->suspend_requested = false;
        core->coreaudio_suspended = false;
        coreaudio_voice_out_buf_unlock(core, "coreaudio_enable_out");
    }
    core->enabled = enable;
    update_out_device_playback_state(core);
}

static void audio_coreaudio_class_init(ObjectClass *klass, const void *data)
{
    AudioMixengBackendClass *k = AUDIO_MIXENG_BACKEND_CLASS(klass);

    k->max_voices_out = 1;
    k->max_voices_in = 0;
    k->voice_size_out = sizeof(CoreaudioVoiceOut);
    k->voice_size_in = 0;

    k->init_out = coreaudio_init_out;
    k->fini_out = coreaudio_fini_out;
    /* wrapper for audio_generic_write */
    k->write = coreaudio_write;
    /* wrapper for audio_generic_buffer_get_free */
    k->buffer_get_free = coreaudio_buffer_get_free;
    /* wrapper for audio_generic_get_buffer_out */
    k->get_buffer_out = coreaudio_get_buffer_out;
    /* wrapper for audio_generic_put_buffer_out */
    k->put_buffer_out = coreaudio_put_buffer_out;
    k->enable_out = coreaudio_enable_out;
}

static const TypeInfo audio_types[] = {
    {
        .name = TYPE_AUDIO_COREAUDIO,
        .parent = TYPE_AUDIO_MIXENG_BACKEND,
        .instance_size = sizeof(AudioCoreaudio),
        .class_init = audio_coreaudio_class_init,
    },
};

DEFINE_TYPES(audio_types)
module_obj(TYPE_AUDIO_COREAUDIO);
