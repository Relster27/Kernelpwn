#include "asm-generic/errno-base.h"
#include "linux/gfp_types.h"
#include "linux/slab.h"
#include "linux/spinlock.h"
#include <linux/init.h>
#include <linux/cdev.h>
#include <linux/module.h>
#include <linux/uaccess.h>
#include <linux/fs.h>
#include <linux/proc_fs.h>
#include <ipmap.h>

// Module metadata
MODULE_LICENSE("GPL");
MODULE_AUTHOR("R0R1");
MODULE_DESCRIPTION("IPV4 maps built right into the kernel");

#define  DEV_NAME           "ipmap"
#define  IPMAP_CACHE        "ipmap_caches"
#define  IPMAP_BITMAP_CACHE "ipmap_bitmap_cache"

static dev_t devnum;
static struct cdev chrdev;

// Allocate an ipmap instance 
static int ipmap_open(struct inode *inode, struct file *filp) {

    ipmap_t *ipmap = kmem_cache_zalloc(ipmap_cache,GFP_KERNEL);
    if (!ipmap) {
        return -ENOMEM;
    }

    ipmap->state = IPMAP_UNINITIALIZED;
    spin_lock(&global_ipmap_lock);
    filp->private_data = ipmap;
    spin_unlock(&global_ipmap_lock);

    return 0;
    
}

// Release the ipmap instance 
static int ipmap_release(struct inode *inode, struct file *filp) {

    spin_lock(&global_ipmap_lock);

    ipmap_bitmap_t *bt = NULL;
    ipmap_t *ipmap = filp->private_data;

    if (ipmap->state == IPMAP_INITIALIZED) {
        bt = ipmap->bitmap;
        ipmap->bitmap = NULL;
    } filp->private_data = NULL;
    spin_unlock(&global_ipmap_lock);

    if (ipmap) {
        kmem_cache_free(ipmap_cache,ipmap);
    }

    if (bt) {
        kmem_cache_free(ipmap_bitmap_cache,bt);
    }

    return 0;

}

// Configure ipmap to hold a range of ips
static noinline int ipmap_configure(ipmap_ctx_t *ctx,ipmap_t *ipmap) {

    if (ipmap->state == IPMAP_UNINITIALIZED) {
        spin_unlock(&global_ipmap_lock);
        ipmap_bitmap_t * bitmap = kmem_cache_zalloc(ipmap_bitmap_cache,GFP_KERNEL);
        spin_lock(&global_ipmap_lock);

        ipmap->bitmap = bitmap;
        if (!ipmap->bitmap) {
            return -ENOMEM;
        }
    }

    if ((ctx->prefix > CIDR_MAX)) {
        return -EINVAL;
    }

    if ((ctx->ip1 > ctx->ip2)) {
        swap(ctx->ip1,ctx->ip2);
    }

    if (!(ctx->flags & IPMAPF_IP2)) {
        if ((ctx->flags & IPMAPF_CIDR)) {
            APPLY_PREFIX(ctx->ip1,ctx->ip2,ctx->prefix);
        } else ctx->ip1 = ctx->ip2;
    } 

    if (((ctx->ip2 - ctx->ip1) + 1) > BITMAP_SIZE) {
        return -EFBIG;
    }

    ipmap->ip_start = ctx->ip1;
    ipmap->ip_end = ctx->ip2;
    ipmap->state = IPMAP_INITIALIZED;
    return 0;

}

// Parse ipmap range for ADD,DELETE functions
static noinline int parse_range_ad(ipmap_ctx_t *ctx,ipmap_t *ipmap) {
    if ((ctx->ip1 < ipmap->ip_start)) {
        return -EINVAL;
    }

    if (!(ctx->flags & IPMAPF_IP2)) {
        if ((ctx->flags & IPMAPF_CIDR)) {
            APPLY_PREFIX(ctx->ip1,ctx->ip2,ctx->prefix);
        } else ctx->ip1 = ctx->ip2;
    } 

    if ((ctx->ip2 > ipmap->ip_end)) {
        return -EINVAL;
    }

    return 0;
}

// IOCTL Interface
static noinline long ipmap_ioctl(struct file *file, unsigned int cmd, unsigned long __user arg) {


    int res = 0;
    ipmap_ctx_t ctx;
    ipmap_t *ipmap;

    if (copy_from_user(&ctx,(void *)arg,sizeof(ipmap_ctx_t))) {
        return -EFAULT;
    } 

    if (ctx.flags & ~(IPMAP_FLAGS)) {
        return -EINVAL;
    }

    spin_lock(&global_ipmap_lock);
    ipmap = file->private_data;

    if ((ipmap->state != IPMAP_INITIALIZED) && cmd != IPMAP_CONFIGURE) {
        res = -EPERM;
        goto ulock_leave;
    }    

    switch (cmd) {
        case IPMAP_CONFIGURE: 
            res = ipmap_configure(&ctx,ipmap);
            break;
            
        case IPMAP_ADD:
        case IPMAP_DEL:
            res = parse_range_ad(&ctx,ipmap);
            if (res < 0) 
                goto ulock_leave;

            for (uint32_t ip = ctx.ip1 ; ip < ctx.ip2 ; ip++) {
                if (adtfns[cmd](ipmap,bitpos(ip,ipmap->ip_start))) {
                if (ctx.flags & IPMAPF_EEXIST) {
                    // Set or test until it already sets/unsets something that exists
                        res = -EEXIST;
                        goto ulock_leave;
            }}} break;
            
        case IPMAP_TEST:
            if ((ctx.ip1 < ipmap->ip_start) ||
                (ctx.ip1 > ipmap->ip_end))  {
                    res = -EINVAL;
                    break;
            } 
            
            res = adtfns[IPMAP_TEST](ipmap,bitpos(ctx.ip1,ipmap->ip_start));
            break;

        default:
            res = -EINVAL;
            break;
    }

ulock_leave:
    spin_unlock(&global_ipmap_lock);
    return res;
    
}

static struct file_operations module_fops = {
  .owner   = THIS_MODULE,
  .open    = ipmap_open,
  .release = ipmap_release,
  .unlocked_ioctl = ipmap_ioctl
};

static int __init setup_ipmap(void) {

    printk(KERN_INFO "IPMAP: Driver loaded\n");

    if(alloc_chrdev_region(&devnum,0,1,DEV_NAME)) {
        return -EBUSY;
    }

    cdev_init(&chrdev,&module_fops);
    chrdev.owner = THIS_MODULE;
    
    ipmap_cache = kmem_cache_create(IPMAP_CACHE,IPMAP_SIZE,0,SLAB_ACCOUNT,NULL);
    ipmap_bitmap_cache = kmem_cache_create_usercopy(IPMAP_BITMAP_CACHE,IPMAP_BITMAP_SIZE,0,
        0,0x0,0x0,NULL);

    if(!ipmap_cache || !ipmap_bitmap_cache)
            return -ENOMEM;
    
    if (cdev_add(&chrdev,devnum, 1)) {
        unregister_chrdev_region(devnum, 1);
        return -EBUSY;
    }

    return 0;

}

// TODO Bucket allocation / free
static void __exit destroy_ipmap(void) {
    cdev_del(&chrdev);
    kmem_cache_destroy(ipmap_cache);
    kmem_cache_destroy(ipmap_bitmap_cache);
    printk(KERN_INFO "IPMAP: Driver unloaded\n");
}

module_init(setup_ipmap);
module_exit(destroy_ipmap);