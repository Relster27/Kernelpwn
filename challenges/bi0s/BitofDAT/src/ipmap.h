#include <linux/types.h>
#include <linux/kref.h>
#include <linux/rbtree_types.h>
#include <linux/rbtree.h>
#include <linux/refcount.h>
#include <linux/slab.h>

#define BITMAP_SIZE 0x1000

enum ipmap_state {
    IPMAP_UNINITIALIZED,
    IPMAP_INITIALIZED,
};

#define IPMAPF_CIDR   ( 1 << 0x0 )
#define IPMAPF_EEXIST ( 1 << 0x1 )
#define IPMAPF_IP2    ( 1 << 0x2 )

#define IPMAP_FLAGS (IPMAPF_CIDR | IPMAPF_EEXIST | IPMAPF_IP2)
#define CIDR_MAX 0x20

typedef struct ipmap_bitmap {
    DECLARE_BITMAP(map,BITMAP_SIZE);
} ipmap_bitmap_t ;

typedef struct ipmap {
    enum ipmap_state state;
    uint32_t ip_start;
    uint32_t ip_end;
    struct ipmap_bitmap *bitmap;
} ipmap_t ;

typedef struct ipmap_ctx {
    uint32_t ip1;
    uint32_t ip2;
    uint8_t prefix;
    uint8_t flags;
} ipmap_ctx_t;

#define IPMAP_SIZE sizeof(ipmap_t)
#define IPMAP_BITMAP_SIZE sizeof(ipmap_bitmap_t)

enum ipmap_oper {
    IPMAP_ADD,
    IPMAP_DEL,
    IPMAP_TEST,
    IPMAP_CONFIGURE
};

static int ipmap_add(ipmap_t *ipmap,u16 bit) {
    return test_and_set_bit(bit,ipmap->bitmap->map);
}

static int ipmap_del(ipmap_t *ipmap,u16 bit) {
    return !!test_and_clear_bit(bit,ipmap->bitmap->map);
}

static int ipmap_test(ipmap_t *ipmap,u16 bit) {
    return test_bit(bit,ipmap->bitmap->map);
}

#define CIDR_MASK(prefix) \
    ((prefix) == 0 ? 0U : (~0U << (32 - (prefix))))


// Apply cidr prefix
#define APPLY_PREFIX(ip_start,ip_end,prefix)\
    do { \
        ip_start = ip_start & CIDR_MASK(prefix);  \
        ip_end   = ip_start | ~CIDR_MASK(prefix); \
    } while (0)

#define bitpos(ip,ip_start) (ip - ip_start)

int (*adtfns[IPMAP_CONFIGURE])(ipmap_t *ipmap,u16 bit) = {
    ipmap_add,
    ipmap_del,
    ipmap_test
};

struct kmem_cache *ipmap_bitmap_cache;
struct kmem_cache *ipmap_cache;

static DEFINE_SPINLOCK(global_ipmap_lock);