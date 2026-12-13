/*
 * MalTrace benign PE fixture.
 * A harmless console program for testing PE parsing, objdump disassembly, Ghidra decompilation and
 * function navigation. It only computes values in memory and prints them. It does not read or write
 * files, touch the registry, open network connections, start processes or load code at run time.
 *
 * Build: see fixtures/pe/BUILD.md. Run: fixture.exe [optional word to search]
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>

#define MAX_ITEMS 16
#define NAME_LEN 24

typedef enum { STATUS_OK = 0, STATUS_EMPTY = 1, STATUS_RANGE = 2, STATUS_FORMAT = 3 } status_t;

typedef struct {
    char name[NAME_LEN];
    int quantity;
    double price;
} item_t;

typedef struct {
    item_t items[MAX_ITEMS];
    int count;
} inventory_t;

/* ---------- error handling ---------- */
static const char *status_text(status_t s) {
    switch (s) {
    case STATUS_OK: return "ok";
    case STATUS_EMPTY: return "empty input";
    case STATUS_RANGE: return "value out of range";
    case STATUS_FORMAT: return "invalid format";
    default: return "unknown status";
    }
}

/* ---------- string processing ---------- */
static status_t normalize_word(const char *in, char *out, size_t out_len) {
    size_t j = 0;
    if (in == NULL || *in == '\0') return STATUS_EMPTY;
    for (size_t i = 0; in[i] != '\0'; i++) {
        if (j + 1 >= out_len) return STATUS_RANGE;
        if (isalpha((unsigned char)in[i])) out[j++] = (char)tolower((unsigned char)in[i]);
        else if (in[i] == '-' || in[i] == '_') continue;
        else return STATUS_FORMAT;
    }
    out[j] = '\0';
    return j ? STATUS_OK : STATUS_EMPTY;
}

static int count_vowels(const char *s) {
    int n = 0;
    for (; *s; s++) {
        switch (tolower((unsigned char)*s)) {
        case 'a': case 'e': case 'i': case 'o': case 'u': n++; break;
        default: break;
        }
    }
    return n;
}

static void reverse_in_place(char *s) {
    size_t len = strlen(s);
    for (size_t i = 0; i < len / 2; i++) {
        char t = s[i];
        s[i] = s[len - 1 - i];
        s[len - 1 - i] = t;
    }
}

/* ---------- mathematics ---------- */
static unsigned long long factorial(unsigned n) { return n <= 1 ? 1ULL : n * factorial(n - 1); }

static int gcd(int a, int b) {
    while (b != 0) { int t = a % b; a = b; b = t; }
    return a < 0 ? -a : a;
}

static int is_prime(int n) {
    if (n < 2) return 0;
    if (n % 2 == 0) return n == 2;
    for (int d = 3; d * d <= n; d += 2) if (n % d == 0) return 0;
    return 1;
}

static double mean(const int *v, int n) {
    long sum = 0;
    for (int i = 0; i < n; i++) sum += v[i];
    return n ? (double)sum / n : 0.0;
}

/* ---------- sorting and searching ---------- */
static void insertion_sort(int *v, int n) {
    for (int i = 1; i < n; i++) {
        int key = v[i], j = i - 1;
        while (j >= 0 && v[j] > key) { v[j + 1] = v[j]; j--; }
        v[j + 1] = key;
    }
}

static int compare_items(const void *a, const void *b) {
    const item_t *x = (const item_t *)a, *y = (const item_t *)b;
    double tx = x->price * x->quantity, ty = y->price * y->quantity;
    if (tx < ty) return 1;
    if (tx > ty) return -1;
    return strcmp(x->name, y->name);
}

static int binary_search(const int *v, int n, int target) {
    int lo = 0, hi = n - 1;
    while (lo <= hi) {
        int mid = lo + (hi - lo) / 2;
        if (v[mid] == target) return mid;
        if (v[mid] < target) lo = mid + 1; else hi = mid - 1;
    }
    return -1;
}

/* ---------- structures ---------- */
static status_t inventory_add(inventory_t *inv, const char *name, int quantity, double price) {
    char clean[NAME_LEN];
    status_t s;
    if (inv->count >= MAX_ITEMS) return STATUS_RANGE;
    if (quantity < 0 || price < 0.0) return STATUS_RANGE;
    s = normalize_word(name, clean, sizeof clean);
    if (s != STATUS_OK) return s;
    memcpy(inv->items[inv->count].name, clean, strlen(clean) + 1);  /* clean is shorter than NAME_LEN */
    inv->items[inv->count].quantity = quantity;
    inv->items[inv->count].price = price;
    inv->count++;
    return STATUS_OK;
}

static const item_t *inventory_find(const inventory_t *inv, const char *name) {
    for (int i = 0; i < inv->count; i++)
        if (strcmp(inv->items[i].name, name) == 0) return &inv->items[i];
    return NULL;
}

static double inventory_total(const inventory_t *inv) {
    double total = 0.0;
    for (int i = 0; i < inv->count; i++) {
        const item_t *it = &inv->items[i];
        if (it->quantity > 100) total += it->price * it->quantity * 0.9;   /* bulk discount */
        else if (it->quantity > 10) total += it->price * it->quantity * 0.95;
        else total += it->price * it->quantity;
    }
    return total;
}

static int classify(int value) {
    if (value < 0) return -1;
    if (value == 0) return 0;
    if (value < 10) { if (value % 2 == 0) return 2; return 1; }
    if (value < 100) return is_prime(value) ? 4 : 3;
    return 5;
}

int main(int argc, char **argv) {
    inventory_t inv;
    int numbers[] = { 42, 7, 19, 88, 3, 61, 25, 14, 97, 50 };
    int n = (int)(sizeof numbers / sizeof numbers[0]);
    char word[NAME_LEN];
    status_t s;

    memset(&inv, 0, sizeof inv);
    printf("MalTrace benign fixture\n");

    const char *names[] = { "Apple", "banana", "Cherry-Red", "date", "bad word!" };
    const int qty[] = { 12, 150, 3, 40, 1 };
    const double price[] = { 0.5, 0.25, 2.0, 1.25, 9.99 };
    for (int i = 0; i < 5; i++) {
        s = inventory_add(&inv, names[i], qty[i], price[i]);
        printf("add %-12s -> %s\n", names[i], status_text(s));
    }
    qsort(inv.items, (size_t)inv.count, sizeof(item_t), compare_items);
    for (int i = 0; i < inv.count; i++)
        printf("item %d: %s x%d (vowels %d)\n", i, inv.items[i].name, inv.items[i].quantity, count_vowels(inv.items[i].name));
    printf("total %.2f\n", inventory_total(&inv));

    insertion_sort(numbers, n);
    printf("sorted:");
    for (int i = 0; i < n; i++) printf(" %d", numbers[i]);
    printf("\nmean %.1f, gcd(84,36)=%d, 10!=%llu\n", mean(numbers, n), gcd(84, 36), factorial(10));
    printf("index of 61: %d, index of 8: %d\n", binary_search(numbers, n, 61), binary_search(numbers, n, 8));
    for (int i = 0; i < n; i++) printf("classify(%d)=%d%s", numbers[i], classify(numbers[i]), i + 1 < n ? ", " : "\n");

    s = normalize_word(argc > 1 ? argv[1] : "Cherry-Red", word, sizeof word);
    if (s == STATUS_OK) {
        const item_t *found = inventory_find(&inv, word);
        printf("lookup %s: %s\n", word, found ? "found" : "not found");
        reverse_in_place(word);
        printf("reversed: %s\n", word);
    } else {
        printf("lookup failed: %s\n", status_text(s));
        return 2;
    }
    return 0;
}
