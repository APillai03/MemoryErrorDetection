#include<stdio.h>
#include<stdlib.h>
#include<string.h>

#define POISON 0xFD
#define RZ 16

typedef struct Block{
    void* address;
    size_t size;
    int freed;
    const char* file;   
    int line;           
    struct Block* next;
}Block;

static Block* head = NULL;

static size_t total_allocated = 0;
static size_t current_allocated = 0;
static size_t peak_allocated = 0;

void* memalloc_debug(size_t size, const char* file, int line)
{
    unsigned char *ptr = malloc(size + 2*RZ);
    Block* b = malloc(sizeof(Block));

    b->address = ptr + RZ; 
    b->size = size;
    b->freed = 0;
    b->file = file;
    b->line = line;
    b->next = head;
    head = b;

    memset(ptr, POISON, RZ);
    memset(ptr + RZ + size, POISON, RZ);

    total_allocated += size;
    current_allocated += size;
    if (current_allocated > peak_allocated)
        peak_allocated = current_allocated;

    return b->address;
}

#define memalloc(size) memalloc_debug(size, __FILE__, __LINE__)

void check_overflow(Block* b);

void memfree(void* ptr)
{
    Block* b = head;

    while(b) {
        if(b->address == ptr && b->freed) 
        {
            printf("[DOUBLE FREE DETECTED] Block at %p of size %zu already freed!\n",b->address, b->size);
            return;
        }
        else if(b->address == ptr && !b->freed) 
        {
            check_overflow(b);
            memset(ptr, POISON, b->size);
            b->freed = 1;

            current_allocated -= b->size;

            break;
        }
        b = b->next;
    }
}

void report_leaks() 
{
    for (Block* b = head; b; b = b->next) 
    {
        if (b->freed!=1) 
        {
            printf("[LEAK DETECTED] Block at %p of size %zu allocated at %s:%d not freed!\n",b->address, b->size, b->file, b->line);
        }
    }
}

void report_uaf() {
    for (Block* b = head; b; b = b->next) {
        if (b->freed == 1) 
        {
            unsigned char* p = (unsigned char*)b->address;
            for (size_t i = 0; i < b->size; i++) 
            {
                if (p[i] != POISON) 
                {
                    printf("[UAF DETECTED] Freed block at %p was modified after free!  %c\n",b->address, p[i]);
                    break; 
                }
            }
        }
    }
}

void report_stats() 
{
    printf("\n[STATS] Total allocated: %zu bytes\n", total_allocated);
    printf("[STATS] Peak usage:      %zu bytes\n", peak_allocated);
    printf("[STATS] Still allocated: %zu bytes\n\n", current_allocated);
}

void cleanup_all(void) 
{
    Block* b = head;
    while (b) 
    {
        if (b->freed)
        {
            unsigned char* base = (unsigned char*)b->address - RZ;
            free(base);
        }  
        Block* tmp = b;
        b = b->next;
        free(tmp);
    }
    head = NULL;

    report_stats();
}

void check_overflow(Block* b) 
{
    unsigned char* base = (unsigned char*)b->address - RZ;
    for (int i = 0; i < RZ; i++) 
    {
        if (base[i] != POISON || base[RZ + b->size + i] != POISON) 
        {   
            printf("[OVERFLOW DETECTED] Block at %p of size %zu allocated at %s:%d\n",
                   b->address, b->size, b->file, b->line);
            return;
        }
    }
}
