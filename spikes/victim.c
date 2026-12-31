#include <stdio.h>
#include <stdlib.h>
#include <string.h>
struct s { char name[16]; long *count; };
struct s *g;
void handle(int n){
  if(n==10) memcpy(g->name,"AAAAAAAAAAAAAAAAAAAAAAAA",24);
  if(n==50) ++*g->count;
}
void loop(void){
  for(int n=1;n<=50;n++)
    handle(n);
}
int main(){
  g=malloc(sizeof *g);
  g->count=calloc(1,8);
  loop();
  puts("ok");
}
