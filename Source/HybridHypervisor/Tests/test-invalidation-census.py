#!/usr/bin/env python3
"""Emit a host-only fixture comparing production census behavior with the uncounted reuse reference.

    python3 Tests/test-invalidation-census.py --emit-c /tmp/invalidation-census.c
    nice -n 10 clang -O2 -Wall -Wextra -Werror /tmp/invalidation-census.c -o /tmp/invalidation-census
    /tmp/invalidation-census

No guest, Engine or executable generated code is run. fetch/bytes/CAS/cache helpers are observable stubs.
"""
import argparse
import json
from pathlib import Path
import re

engine = Path(__file__).resolve().parents[1]
current = (engine / 'Sources/CEngine/translate.c').read_text()
monitor = (engine / 'Monitor/monitor.c').read_text()
header_text = (engine / 'Sources/CEngine/include/translator.h').read_text()


def function(source, name):
    match = re.search(r'(?m)^(?:static )?(?:inline )?\w+\s+\**' + name + r'\([^;{]*\)\s*\{', source)
    assert match, name
    at, depth = match.end(), 1
    while depth:
        depth += (source[at] == '{') - (source[at] == '}')
        at += 1
    return source[match.start():at]


parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('--emit-c', type=Path, required=True)
args = parser.parse_args()
# Verify targeted call-site and state-dispatch invariants in monitor.c and translator.h
# without brittle byte-for-byte hash pinning of large uncompiled functions.
for field in ('TR_REUSE_REJECT_KINDS', 'profile_invalidations', 'no_reuse', 'reuse_attempts', 'reuse_reject'):
    if not re.search(r'\b' + field + r'\b', header_text):
        raise ValueError('missing translator.h declaration: ' + field)

pt_slot_changed = function(monitor, 'pt_slot_changed')
if 'pt_slot_changed_impl(' not in pt_slot_changed:
    raise ValueError('pt_slot_changed must delegate to pt_slot_changed_impl')

pt_slot_changed_impl = function(monitor, 'pt_slot_changed_impl')
for marker in ('zap_why = KILL_PT_LEAF;', 'if (!skip_flood && pt_flood_decision(d, nobody_home)) {', 'zap_why = KILL_PT_FLOOD;'):
    if marker not in pt_slot_changed_impl:
        raise ValueError('pt_slot_changed_impl missing expected site: ' + marker)

concurrent_pt_write = function(monitor, 'handle_data_abort_pt_write_concurrent')
if 'pt_flood_decision_ex(d, nobody_home, is_wide_zero)' not in concurrent_pt_write:
    raise ValueError('handle_data_abort_pt_write_concurrent missing pt_flood_decision_ex call site')
if 'pt_flood_decision_ex(d, nobody_home, false)' not in function(monitor, 'pt_flood_decision'):
    raise ValueError('pt_flood_decision must delegate to pt_flood_decision_ex')

zap_entry = function(monitor, 'zap_entry')
if 'mmu_xmark_zap(' not in zap_entry:
    raise ValueError('zap_entry missing mmu_xmark_zap call site')

handle_data_abort = function(monitor, 'handle_data_abort')
for marker in ('pt_slot_changed_impl(', 'shadow_write_finish()', 'pool_reclaim()'):
    if marker not in handle_data_abort:
        raise ValueError('handle_data_abort missing expected dispatch site: ' + marker)

shadow_write_finish = function(monitor, 'shadow_write_finish')
if 'pt_slot_changed(' not in shadow_write_finish:
    raise ValueError('shadow_write_finish missing pt_slot_changed call site')

pool_reclaim = function(monitor, 'pool_reclaim')
for marker in ('c->stat_pool_reclaim++', 'zap_why = KILL_RECLAIM;'):
    if marker not in pool_reclaim:
        raise ValueError('pool_reclaim missing expected site: ' + marker)
# Runtime policy/path coverage comes from the actual two/four-CPU and pool-
# pressure fixtures, not the spelling of an environment initializer. This
# historical census comparison is narrower than those functional tests.
header = json.dumps(str(engine / 'Sources/CEngine/include/translator.h'))
hostblock = re.search(r'typedef struct\s*\{[^}]*\}\s*HostBlock;', current)
if not hostblock:
    raise ValueError('missing HostBlock definition')
prefix = r'''
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include HEADER
typedef uint64_t u64;
typedef uint32_t u32;
#define KEY_DOMAIN 0x40000000u
#define WORD_NOP 0xd503201fu
#define WORD_DEAD (0xd4000001u | SVC_DEAD << 5)
#define PT_FLOOD_WRITES 64
typedef uint16_t u16;
typedef uint8_t u8;
#define HB_MAX_FRAMES 3
HOSTBLOCK
typedef struct { u32 level,view,writes; u64 *parent;u32 xmark_count; } ShadowDesc;
static struct {u32 keeper;} views[2];
static EngineCtx context,*ctx_ptr=&context,*c=&context;
static TrConfig cfg;
static TrStats stats;
static HostBlock hblocks[1];
static u32 walk_paging_flags;
static bool dse_compat_match_hook(u64 rip,void *out){(void)rip;(void)out;return false;}
static bool vm3d_hwvsync_page_has_hook(u64 rip){(void)rip;return false;}
static bool frame_allows_hot_smc(u64 frame,int cpl,bool compat){(void)frame;(void)cpl;(void)compat;return false;}
static void smc_max_note_block(const HostBlock *b,int f){assert(b==hblocks&&f==0);}
static void code_published(void) {}
static u32 frame_head[4],page_head[1];
static u32 dead_slots[1],view_head[2],words[4],*cc_base=words;
static unsigned char ram[0x3000],saved[256],*read_copies=saved;
static bool tr_compat,fetch_ok;
static u64 fetch_gpa;
static u32 zap_why,expected_map_key=1;
static char trace[32];static size_t trace_n;
static void event(char c){assert(trace_n<sizeof(trace)-1);trace[trace_n++]=c;trace[trace_n]=0;}
static u32 dead_slot(u32 key,u64 rip){(void)key;(void)rip;return 0;}
static u32 page_slot(u64 rip){(void)rip;return 0;}
static unsigned char *ram_at(u64 a){assert(a<sizeof(ram));return ram+a;}
static bool fetch_walk(u64 rip,u64 *gpa){assert(rip==0x4000);event('F');*gpa=fetch_gpa;return fetch_ok;}
static int fixture_memcmp(const void *a,const void *b,size_t n){event('B');return memcmp(a,b,n);}
static bool fixture_cas(u32 *p,u32 *expected,u32 desired,bool weak,int success,int failure){
    (void)weak;(void)success;(void)failure;event('C');if(*p!=*expected){*expected=*p;return false;}*p=desired;return true;}
static void sys_icache_invalidate(void *p,size_t n){assert(p==words&&n==4);event('I');}
static void map_insert(int key,u64 rip,u32 idx){assert((u32)key==expected_map_key&&rip==0x4000&&idx==1);event('M');}
static u64 tr_cc_va(const u32 *p){return (u64)(uintptr_t)p;}
#define memcmp fixture_memcmp
#define __atomic_compare_exchange_n fixture_cas
'''.replace('HEADER', header).replace('HOSTBLOCK', hostblock.group())
# Deliberately independent of production rejection accounting. The fixture
# supplies one single-frame block, one slot and initially empty chains.
# Matches production reuse_dead_block frame policy: KEY_PFN_USER blocks remain
# pinned to their encoded PFN, while non-user-key single-frame blocks may
# migrate to a different in-RAM frame (< cfg.ram_size) if bytes still match.
reference = r"""
static bool reuse_baseline(u32 key, int cpl, u64 rip, TrResult *res) {
    HostBlock *b = &hblocks[0];
    u64 gpa;
    if (cfg.no_reuse || !dead_slots[0] || !b->dead || b->rip != rip ||
        b->view != key || !b->read_bytes || b->cpl != cpl ||
        b->compat != tr_compat || b->avx != !!(walk_paging_flags & TR_WALK_AVX) ||
        !fetch_walk(rip, &gpa))
        return false;
    u64 new_frame = gpa & ~0xfffULL;
    if (IS_KEY_PFN_USER(key) && (new_frame != (((u64)(key & 0x00FFFFFFu)) << 12) || new_frame != b->frame[0]))
        return false;
    if (new_frame != b->frame[0] && (b->frame[1] != ~0ULL || b->frame[2] != ~0ULL || new_frame >= cfg.ram_size))
        return false;
    if ((context.vcpu_count > 1 && b->first_word != WORD_NOP) ||
        memcmp(ram_at(new_frame + b->read_off), saved, b->read_bytes))
        return false;
    u32 dead = WORD_DEAD;
    if (!__atomic_compare_exchange_n(words, &dead, b->first_word, false,
                                     __ATOMIC_ACQ_REL, __ATOMIC_RELAXED))
        return false;
    sys_icache_invalidate(words, 4);
    b->dead = false;
    b->frame[0] = new_frame;
    b->on_frame = b->on_page = true;
    frame_head[b->frame[0] >> 12] = page_head[0] = 1;
    if (!(key & KEY_DOMAIN)) {
        b->on_view = true;
        view_head[key] = 1;
    }
    map_insert((int)key, rip, 1);
    res->arm = tr_cc_va(words);
    res->frames[0] = b->frame[0];
    res->key = (int)key;
    stats.reused++;
    return true;
}
"""
functions = '\n'.join((function(current, 'reuse_rejected'), function(current, 'reuse_dead_block'),
                        reference,
                        function(monitor, 'mmu_xmark_zap'), function(monitor, 'pt_flood_threshold'),
                        function(monitor, 'pt_flood_decision_ex'), function(monitor, 'pt_flood_decision')))
checks = r'''
#undef memcmp
static void reset(int failure,bool enabled){
    memset(&context,0,sizeof(context));memset(&stats,0,sizeof(stats));memset(&cfg,0,sizeof(cfg));
    memset(hblocks,0,sizeof(hblocks));memset(frame_head,0,sizeof(frame_head));memset(page_head,0,sizeof(page_head));memset(view_head,0,sizeof(view_head));
    memset(ram,0,sizeof(ram));memset(saved,0,sizeof(saved));memset(trace,0,sizeof(trace));trace_n=0;
    cfg.profile_invalidations=enabled;dead_slots[0]=1;fetch_ok=true;fetch_gpa=0x1000;tr_compat=false;walk_paging_flags=0;expected_map_key=1;
    context.vcpu_count=2;words[0]=WORD_DEAD;
    HostBlock *b=hblocks;b->dead=true;b->rip=0x4000;b->view=1;b->cpl=3;b->read_bytes=4;b->frame[0]=0x1000;b->frame[1]=b->frame[2]=~0ULL;cfg.ram_size=0x2000;b->first_word=WORD_NOP;
    switch(failure){
    case TR_REUSE_DISABLED:cfg.no_reuse=true;break;
    case TR_REUSE_NO_SLOT:dead_slots[0]=0;break;
    case TR_REUSE_NOT_DEAD:b->dead=false;break;
    case TR_REUSE_RIP:b->rip++;break;
    case TR_REUSE_KEY:b->view=0;break;
    case TR_REUSE_NO_READ_COPY:b->read_bytes=0;break;
    case TR_REUSE_CPL:b->cpl=0;break;
    case TR_REUSE_COMPAT:b->compat=true;break;
    case TR_REUSE_FETCH:fetch_ok=false;break;
    case TR_REUSE_FRAME:fetch_gpa=0x2000;break;
    case TR_REUSE_SMP_ENTRY:b->first_word=1;break;
    case TR_REUSE_BYTES:ram[0x1000]=1;break;
    case TR_REUSE_ENTRY_CAS:words[0]=1;break;
    default:break;
    }
    // Later failed conditions must not be touched after an earlier rejection.
    if(failure<TR_REUSE_FETCH)fetch_ok=false;
}
int main(void){
    for(int enabled=0;enabled<2;enabled++)for(int failure=0;failure<=TR_REUSE_REJECT_KINDS;failure++){
        TrResult a={0},b={0};reset(failure,enabled);bool old=reuse_baseline(1,3,0x4000,&a);
        HostBlock block=hblocks[0];u32 word=words[0];char oldtrace[32];memcpy(oldtrace,trace,sizeof(trace));
        u32 frame=frame_head[1],page=page_head[0],view=view_head[1];u64 reused=stats.reused;
        reset(failure,enabled);bool now=reuse_dead_block(1,3,0x4000,&b);
        assert(old==(failure==TR_REUSE_REJECT_KINDS));
        assert(old==now&&memcmp(&a,&b,sizeof(a))==0&&memcmp(&block,hblocks,sizeof(block))==0);
        assert(word==words[0]&&frame==frame_head[1]&&page==page_head[0]&&view==view_head[1]&&reused==stats.reused);
        assert(strcmp(oldtrace,trace)==0);assert(stats.reuse_attempts==(u64)enabled);
        for(int i=0;i<TR_REUSE_REJECT_KINDS;i++)assert(stats.reuse_reject[i]==(u64)(enabled&&i==failure));
    }
    // AVX mismatch rejects with TR_REUSE_COMPAT before fetch_walk.
    {
        TrResult a={0},b={0};reset(TR_REUSE_REJECT_KINDS,true);walk_paging_flags=TR_WALK_AVX;fetch_ok=false;
        assert(!reuse_baseline(1,3,0x4000,&a));
        reset(TR_REUSE_REJECT_KINDS,true);walk_paging_flags=TR_WALK_AVX;fetch_ok=false;
        assert(!reuse_dead_block(1,3,0x4000,&b));
        assert(trace_n==0&&stats.reuse_reject[TR_REUSE_COMPAT]==1);
    }
    // Non-user-key single-frame block migrates to a different in-RAM frame when bytes match;
    // multi-frame blocks and IS_KEY_PFN_USER blocks do not migrate across frames.
    {
        TrResult a={0},b={0};reset(TR_REUSE_REJECT_KINDS,true);cfg.ram_size=0x3000;fetch_gpa=0x2000;
        assert(reuse_baseline(1,3,0x4000,&a));
        HostBlock block=hblocks[0];u32 f1=frame_head[1],f2=frame_head[2];
        reset(TR_REUSE_REJECT_KINDS,true);cfg.ram_size=0x3000;fetch_gpa=0x2000;
        assert(reuse_dead_block(1,3,0x4000,&b));
        assert(memcmp(&a,&b,sizeof(a))==0&&memcmp(&block,hblocks,sizeof(block))==0);
        assert(b.frames[0]==0x2000&&f1==0&&f2==1&&frame_head[1]==0&&frame_head[2]==1);
        reset(TR_REUSE_REJECT_KINDS,true);cfg.ram_size=0x3000;fetch_gpa=0x2000;hblocks[0].frame[1]=0x2000;
        assert(!reuse_dead_block(1,3,0x4000,&b)&&stats.reuse_reject[TR_REUSE_FRAME]==1);
        reset(TR_REUSE_REJECT_KINDS,true);cfg.ram_size=0x3000;fetch_gpa=0x2000;hblocks[0].frame[2]=0x2000;
        assert(!reuse_dead_block(1,3,0x4000,&b)&&stats.reuse_reject[TR_REUSE_FRAME]==1);
        u32 pfn_key=KEY_PFN_USER|1u;
        reset(TR_REUSE_REJECT_KINDS,true);cfg.ram_size=0x3000;hblocks[0].view=pfn_key;expected_map_key=pfn_key;
        assert(reuse_baseline(pfn_key,3,0x4000,&a));
        reset(TR_REUSE_REJECT_KINDS,true);cfg.ram_size=0x3000;hblocks[0].view=pfn_key;expected_map_key=pfn_key;
        assert(reuse_dead_block(pfn_key,3,0x4000,&b)&&memcmp(&a,&b,sizeof(a))==0&&!hblocks[0].on_view);
        reset(TR_REUSE_REJECT_KINDS,true);cfg.ram_size=0x3000;hblocks[0].view=pfn_key;fetch_gpa=0x2000;
        assert(!reuse_dead_block(pfn_key,3,0x4000,&b)&&stats.reuse_reject[TR_REUSE_FRAME]==1);
    }
    // Exhaustive eligibility/threshold/inactive/keeper combinations, including u32 wraparound.
    const u32 writes[]={0,63,64,UINT32_MAX};
    for(int enabled=0;enabled<2;enabled++)for(u32 level=0;level<4;level++)for(int parent=0;parent<2;parent++)
    for(int inactive=0;inactive<2;inactive++)for(int keeper=0;keeper<2;keeper++)for(size_t i=0;i<4;i++){
        memset(&context,0,sizeof(context));context.profile_mmu_observations=enabled;views[0].keeper=keeper;
        ShadowDesc a={level,0,writes[i],parent?(u64 *)words:NULL,0},b=a;
        bool old=a.level<3&&a.parent&&(++a.writes>PT_FLOOD_WRITES||inactive);
        bool now=pt_flood_decision(&b,inactive);
        assert(old==now&&a.writes==b.writes);
        u32 threshold=b.writes>PT_FLOOD_WRITES,cause=threshold?(inactive?2:0):1;
        for(u32 k=0;k<6;k++)assert(context.stat_mmu_flood_decisions[k]==(u64)(enabled&&old&&k==cause*2+(u32)keeper));
    }
    for(int enabled=0;enabled<2;enabled++)for(u32 reason=0;reason<KILL_KINDS;reason++)for(int keeper=0;keeper<2;keeper++)for(int valid=0;valid<2;valid++){
        memset(&context,0,sizeof(context));context.profile_mmu_observations=enabled;views[0].keeper=keeper;zap_why=reason;
        mmu_xmark_zap((1ULL<<55)|valid,0);
        for(u32 i=0;i<KILL_KINDS*4;i++)assert(context.stat_mmu_xmark_zaps[i]==(u64)(enabled&&i==reason*4+(u32)keeper*2+(u32)valid));
    }
    // Experimental guard alters only eligible inactive-keeper decisions below the unchanged threshold.
    for(int profile=0;profile<2;profile++)for(int guard=0;guard<2;guard++)for(u32 level=0;level<4;level++)
    for(int parent=0;parent<2;parent++)for(int inactive=0;inactive<2;inactive++)for(int keeper=0;keeper<2;keeper++)for(size_t i=0;i<4;i++){
        memset(&context,0,sizeof(context));context.profile_mmu_observations=profile;context.keeper_inactive_guard=guard;views[0].keeper=keeper;
        ShadowDesc a={level,0,writes[i],parent?(u64 *)words:NULL,0},b=a;
        bool eligible=a.level<3&&a.parent;
        bool old=eligible&&(++a.writes>PT_FLOOD_WRITES||inactive);
        bool suppressed=guard&&eligible&&inactive&&keeper&&a.writes<=PT_FLOOD_WRITES;
        bool fallback=guard&&eligible&&inactive&&keeper&&a.writes>PT_FLOOD_WRITES;
        bool now=pt_flood_decision(&b,inactive);
        assert(now==(old&&!suppressed)&&a.writes==b.writes);
        assert(context.stat_keeper_inactive_suppressed==(u64)suppressed);
        assert(context.stat_keeper_inactive_threshold_fallbacks==(u64)fallback);
        u64 decisions=0;for(u32 k=0;k<6;k++)decisions+=context.stat_mmu_flood_decisions[k];
        assert(decisions==(u64)(profile&&now));
    }
    // Hybrid code-bearing leaf tables get the extended threshold and a
    // grace period for inactive, non-keeper views.
    memset(&context,0,sizeof(context));context.hybrid=1;views[0].keeper=0;
    ShadowDesc code={0,0,0,(u64 *)words,1};
    for(u32 n=1;n<=33;n++)assert(pt_flood_decision(&code,true)==(n>32));
    code.writes=0;
    for(u32 n=1;n<=129;n++)assert(pt_flood_decision(&code,false)==(n>128));
    // With no walks resetting writes, stores1..64 stay tracked and store65 takes the original fallback.
    memset(&context,0,sizeof(context));context.keeper_inactive_guard=1;views[0].keeper=1;
    ShadowDesc table={0,0,0,(u64 *)words,0};
    for(u32 n=1;n<=65;n++){assert(pt_flood_decision(&table,true)==(n>64));assert(table.writes==n);}
    assert(context.stat_keeper_inactive_suppressed==64&&context.stat_keeper_inactive_threshold_fallbacks==1);
    puts("PASS: reuse state/order and flood baseline equivalence; guard on/off eligibility/increments/wrap/counters and 65-store fallback");
    return 0;
}
'''
args.emit_c.write_text(prefix + functions + checks)
print('Wrote', args.emit_c)
