// Безвредная проверка: ошибки процессора подряд должны выглядеть как на настоящем ПК и не обрывать проверку. gcc -O1 -w
#include <windows.h>
#include <stdio.h>
static int bad;static DWORD code;static int skip;
LONG WINAPI veh(EXCEPTION_POINTERS*e){ code=e->ExceptionRecord->ExceptionCode; if(++bad>50)ExitProcess(9);
#ifdef _WIN64
 e->ContextRecord->Rip+=skip;
#else
 e->ContextRecord->Eip+=skip;
#endif
 return -1;}
#define T(n,k,x) code=0;skip=k;__asm__ volatile(x:::"eax","ecx","edx","memory");printf("%s %lx\n",n,code);fflush(stdout);
int main(){AddVectoredExceptionHandler(1,veh);
 for(int i=0;i<2;i++){T("vm",1,"mov $0x564D5868,%%eax\n mov $10,%%ecx\n mov $0x5658,%%edx\n in %%dx,%%eax\n");
 T("hlt",1,"hlt\n");T("div",2,"xor %%ecx,%%ecx\n xor %%edx,%%edx\n mov $5,%%eax\n div %%ecx\n");T("cli",1,"cli\n");T("ud2",2,"ud2\n");T("null",2,"xor %%eax,%%eax\n mov (%%rax),%%ecx\n");T("rdmsr",2,"rdmsr\n");}
 printf("end %d\n",bad);return 0;}
