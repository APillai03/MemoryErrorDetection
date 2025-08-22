#include "ledger.c"
#include<stdio.h>
#include<stdlib.h>

int main() 
{
    int* ptr1 = (int*)memalloc(20 * sizeof(int));
    
    void* ptr2 = memalloc(200);
    int* ptr3 = (int*)memalloc(20 * sizeof(int));

    //memfree(ptr1);
    
    memfree(ptr2);
    memfree(ptr2);
    
    memfree(ptr3);
    ptr3[0] = 23;
    ptr1[20] = 34;
    
    report_leaks();
    report_uaf();
    cleanup_all();
    return 0;
}