#include <compiler.h>
#include <kpmodule.h>
#include <linux/uaccess.h>
#include <linux/errno.h>
#include <asm-generic/unistd.h>
#include <linux/string.h>
#include <ctype.h>
#include <ktypes.h>
#include <hook.h>
#include <syscall.h>
#include <kputils.h>
#include <common.h>
#include <linux/mm_types.h>

KPM_NAME("kpm_kread");
KPM_VERSION("1.0.0");
KPM_LICENSE("GPL v2");
KPM_AUTHOR("溺");
KPM_DESCRIPTION("https://github.com/niqiuqiux/kpm_kread");

#define min(a, b) ((a) < (b) ? (a) : (b))
#define max(a, b) ((a) > (b) ? (a) : (b))

bool init_error = false;
static uint64_t key_vertify = 0;
static unsigned int ioctl_cmd = 0;

#define kfunc_match(func)                                \
    kfunc_lookup_name(func);                             \
    if (!kf_##func) {                                    \
        logkd("[-kp] Failed to find kfunc %s\n", #func); \
        init_error = true;                               \
    };

#define kvar_match(var)                                \
    kvar_lookup_name(var);                             \
    if (!kv_##var) {                                   \
        logkd("[-kp] Failed to find kvar %s\n", #var); \
        init_error = true;                             \
    };

#define kfunc_call(func, ...) \
    if (kf_##func) return kf_##func(__VA_ARGS__);

#define k_rt_call(func, ...) return kf_##func(__VA_ARGS__);

#define k_call(func, ...) kf_##func(__VA_ARGS__)

int kfunc_def(sprintf)(char *buf, const char *fmt, ...);

struct task_struct *kfunc_def(find_task_by_vpid)(pid_t pid);

struct mm_struct *kfunc_def(get_task_mm)(struct task_struct *task);
void kfunc_def(mmput)(struct mm_struct *mm);

void __put_task_struct(struct task_struct *t);
void kfunc_def(free_task)(struct task_struct *tsk);
void kfunc_def(release_task)(struct task_struct *p);

unsigned long kfunc_def(__arch_copy_to_user)(void __user *to, const void *from, unsigned long n);
unsigned long kfunc_def(__arch_copy_from_user)(void *to, const void __user *from, unsigned long n);

struct pid *kfunc_def(find_get_pid)(pid_t pid);
struct task_struct *kfunc_def(get_pid_task)(struct pid *pid, int type);

static inline uint64_t hex_to_u64(const char *hex_str)
{
    uint64_t result = 0;
    const char *ptr = hex_str;

    // 跳过前缀 "0x" 或 "0X"
    if (ptr[0] == '0' && (ptr[1] == 'x' || ptr[1] == 'X')) {
        ptr += 2;
    }

    while (*ptr) {
        char c = *ptr;
        uint64_t value = 0;

        if (c >= '0' && c <= '9') {
            value = c - '0';
        } else if (c >= 'a' && c <= 'f') {
            value = 10 + (c - 'a');
        } else if (c >= 'A' && c <= 'F') {
            value = 10 + (c - 'A');
        } else {
            // 非法字符，停止解析
            break;
        }

        result = (result << 4) | value;
        ptr++;
    }

    return result;
}

static inline int find_char_position(const char *str, char ch)
{
    int index = 0;

    // 遍历字符串，寻找字符ch
    while (str[index] != '\0') {
        if (str[index] == ch) {
            return index; // 找到字符，返回索引位置
        }
        index++;
    }

    return -1; // 字符未找到，返回-1
}

static inline int str_to_positive_int(const char *str)
{
    int result = 0;

    // 遍历字符串
    while (*str) {
        if (isdigit(*str)) {
            result = result * 10 + (*str - '0');
        } else {
            break; // 遇到非数字字符，停止转换
        }
        str++;
    }

    return result;
}

static inline static inline const char *kbasename(const char *path)
{
    const char *tail = kf_strrchr(path, '/');
    return tail ? tail + 1 : path;
}

struct kpm_read
{
    uint64_t key;
    int pid;
    int size;
    uint64_t addr;
    void *buffer;
};

u64 kvar_def(memstart_addr);
u64 CONFIG_ARM64_VA_BITS;
uint64_t phys_offset;
uint64_t page_offset;
uint64_t page_shift_;
uint64_t page_level_;
uint64_t PAGE_SIZE;
uint64_t PAGE_SIZE_MASK;

static inline uint64_t phys_to_virt_(uint64_t phys)
{
    return ((unsigned long)((phys)-phys_offset) | page_offset);
}

static inline uint64_t virt_to_phys_(uint64_t virt)
{
    if (kver > VERSION(5, 0, 0)) {
        return (((virt)-page_offset) + phys_offset);
    } else { //4....
        return (((virt) & ~page_offset) + phys_offset);
    }
}

//return kernel physical address
uint64_t pgtable_to_tkpa(uint64_t pgd, uint64_t va)
{
    uint64_t pxd_bits = page_shift_ - 3;
    uint64_t pxd_ptrs = 1u << pxd_bits;
    uint64_t pxd_va = pgd;
    uint64_t pxd_pa = virt_to_phys_(pxd_va);
    uint64_t pxd_entry_va = 0;
    uint64_t block_lv = 0;

    for (int64_t lv = 4 - page_level_; lv < 4; lv++) {
        uint64_t pxd_shift = (page_shift_ - 3) * (4 - lv) + 3;
        uint64_t pxd_index = (va >> pxd_shift) & (pxd_ptrs - 1);
        pxd_entry_va = pxd_va + pxd_index * 8;
        if (!pxd_entry_va) return 0;
        uint64_t pxd_desc = *((uint64_t *)pxd_entry_va);

        if ((pxd_desc & 0b11) == 0b11) { // table
            pxd_pa = pxd_desc & (((1ul << (48 - page_shift_)) - 1) << page_shift_);
        } else if ((pxd_desc & 0b11) == 0b01) { // block
            //     // 4k page: lv1, lv2. 16k and 64k page: only lv2.
            uint64_t block_bits = (3 - lv) * pxd_bits + page_shift_;
            pxd_pa = pxd_desc & (((1ul << (48 - block_bits)) - 1) << block_bits);
            block_lv = lv;
        } else { // invalid
            return 0;
        }
        //
        pxd_va = phys_to_virt_(pxd_pa);
        if (block_lv) {
            break;
        }
    } //for
    //#if 1
    uint64_t left_bit = page_shift_ + (block_lv ? (3 - block_lv) * pxd_bits : 0);
    uint64_t tpa = pxd_pa + (va & ((1u << left_bit) - 1));
    //uint64_t tlva = phys_to_virt_(tpa);

    //  logkd("tpa: %llx, tlva: %llx, \n", tpa, tlva);
    //logkd("kva val: %d", *(uint64_t *)tlva);
    //#endif
    return tpa;
}

int pgtable_init(void)
{
    // 获取 TCR_EL1 寄存器以确定虚拟地址空间的配置
    uint64_t tcr_el1;
    asm volatile("mrs %0, tcr_el1" : "=r"(tcr_el1));
    uint64_t t1sz = tcr_el1 << 42 >> 58; // bits(tcr_el1, 21, 16)
    uint64_t va1_bits = 64 - t1sz;
    CONFIG_ARM64_VA_BITS = va1_bits;
    uint64_t tg1 = tcr_el1 << 32 >> 62; // bits(tcr_el1, 31, 30)

    // 根据 TG1 确定页面大小
    page_shift_ = 12; // 默认 4KB 页面
    if (tg1 == 1) {
        page_shift_ = 14; // 16KB 页面
    } else if (tg1 == 3) {
        page_shift_ = 16; // 64KB 页面
    }

    page_level_ = (va1_bits - 4) / (page_shift_ - 3);
    uint64_t pxd_bits = page_shift_ - 3;
    uint64_t pxd_ptrs = 1u << pxd_bits;

    // 根据内核版本设置不同的 page_offset
    if (kver > VERSION(5, 0, 0)) {
        page_offset = (-(UL(1) << (va1_bits)));
    } else {
        page_offset = (UL(0xffffffffffffffff) - (UL(1) << (va1_bits - 1)) + 1);
    }

    // 获取物理内存起始地址
    kvar_match(memstart_addr);
    phys_offset = *kv_memstart_addr;
    // logkd("kp  phys_offset:%lx\n", phys_offset);
    // logkd("kp page_offset:%llx\n", page_offset);
    // logkd("kp page_level:%d\n", page_level_);
    // logkd("kp pxd_bits:%d\n", pxd_bits);
    // logkd("kp pxd_ptrs:%d\n", pxd_ptrs);
    uint64_t ttbr1_el1;
    asm volatile("mrs %0, ttbr1_el1" : "=r"(ttbr1_el1));
    uint64_t baddr = ttbr1_el1 & 0xFFFFFFFFFFFE;
    PAGE_SIZE = 1 << page_shift_;
    PAGE_SIZE_MASK = ~(PAGE_SIZE - 1);

    return 0;
}

// rw memory
int my_mod_rw(int pid, uint64_t va, size_t len, void *__user out, int rw)
{
    int ret = -EFAULT;
    struct task_struct *task = NULL;
    struct mm_struct *mm = NULL;
    uint64_t tkpa = 0;

    task = k_call(find_task_by_vpid, pid);
    if (!task) {
        // logkd("[-kread] find_task_by_vpid failed for pid %d\n", pid);
        goto out;
    }

    mm = k_call(get_task_mm, task);
    if (!mm) {
        //  logkd("[-kread] get_task_mm failed for pid %d\n", pid);
        goto out;
    }

    // 获取进程的页目录
    uintptr_t pgd = *(uintptr_t *)((uintptr_t)mm + mm_struct_offset.pgd_offset);
    tkpa = pgtable_to_tkpa(pgd, va); //kernel physical address
    if (!tkpa) //pfn_valid
    {
        //logkd("[-kread] pa failed\n");
        goto out;
    }

    // 计算页内偏移和要操作的数据块大小
    unsigned long page_offset = va & (PAGE_SIZE - 1);
    unsigned long chunk_size = min(len, PAGE_SIZE - page_offset);

    void *tkva = (void *)phys_to_virt_(tkpa); //kernel virtual address
    if (rw == 0) { //read
        ret = k_call(__arch_copy_to_user, out, tkva, chunk_size);
    } else { //write
        ret = k_call(__arch_copy_from_user, tkva, out, chunk_size);
    }
    if (ret < 0) {
        //logkd("[-kread] copy to user failed \n");
    }

out:
    
    if (mm) {
        k_call(mmput, mm);
    }
    return ret;
}

void init_cmd(void)
{
    key_vertify = get_random_u64();
    ioctl_cmd = (unsigned int)get_random_u64();

    logkd("kp init_cmd: %lx-%lx\n", key_vertify, ioctl_cmd);
}
static long _before(hook_fargs3_t *args, void *udata) {};

static long syscall_hook_control0(const char *args, char *__user out_msg, int outlen)
{
    char *msg = args;
    if (kf_strcmp(msg, "get_key") == 0) {
        char key[256];
        kf_memset(key, 0, 256);
        k_call(sprintf, key, "%llx-%lx", key_vertify, ioctl_cmd);
        if (k_call(__arch_copy_to_user, out_msg, key, sizeof(key)) != 0) {
            return -EFAULT;
        }
        logkd("kp get_key: %s\n", key);
        return 0;
    }

    return 0;
}

static long syscall_hook_demo_init(const char *args, const char *event, void *__user reserved)
{
    init_cmd();
    pgtable_init();

    kfunc_match(sprintf);
    kfunc_match(find_task_by_vpid);
    kfunc_match(get_task_mm);
    kfunc_match(mmput);
    kfunc_match(__arch_copy_to_user);
    kfunc_match(__arch_copy_from_user);

    kfunc_match(get_pid_task);

    if (init_error) {
        logke("[-kread] init error\n");
        return -1;
    }

    hook_err_t err = fp_hook_syscalln(__NR_ioctl, 3, _before, 0, 0);
    if (err) {
        logke("[-kread] install hook error: %d\n", err);
        return -err;
    }
    logkd("[+kread] hook installed successfully\n");
    return 0;
}

static long syscall_hook_demo_exit(void *__user reserved)
{
    fp_unhook_syscalln(__NR_ioctl, _before, 0);
    logkd("[+kread] hook uninstalled\n");
    return 0;
}

KPM_INIT(syscall_hook_demo_init);
KPM_CTL0(syscall_hook_control0);
KPM_EXIT(syscall_hook_demo_exit);