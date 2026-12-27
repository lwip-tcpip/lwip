/*
 * Tests of the unix port's sys_arch.c, which lwip_unittests replaces with
 * test/unit/arch/sys_arch.c. They are built with NO_SYS (lwipopts.h here).
 */

#include "lwip/opt.h"
#include "lwip/arch.h"

#include <check.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

/* With 64 numbers, a bit stays 0 (or 1) in all of them with probability 2^-64 */
#define TEST_RAND_COUNT 64

START_TEST(test_unix_rand_all_bits)
{
  u32_t ones = 0;
  u32_t zeros = 0xffffffffUL;
  int i;
  LWIP_UNUSED_ARG(_i);

  for (i = 0; i < TEST_RAND_COUNT; i++) {
    u32_t r = LWIP_RAND();
    ones |= r;
    zeros &= r;
  }
  /* rand() never sets bit 31 where RAND_MAX is 2^31 - 1, as with glibc */
  fail_unless(ones == 0xffffffffUL);
  fail_unless(zeros == 0);
}
END_TEST

START_TEST(test_unix_rand_not_inherited)
{
  u32_t parent[4], child[4];
  int fds[2];
  int status;
  pid_t pid;
  size_t i;
  LWIP_UNUSED_ARG(_i);

  fail_unless(pipe(fds) == 0);
  pid = fork();
  fail_unless(pid >= 0);
  if (pid == 0) {
    for (i = 0; i < 4; i++) {
      child[i] = LWIP_RAND();
    }
    _exit(write(fds[1], child, sizeof(child)) == (ssize_t)sizeof(child) ? 0 : 1);
  }
  close(fds[1]);
  for (i = 0; i < 4; i++) {
    parent[i] = LWIP_RAND();
  }
  fail_unless(read(fds[0], child, sizeof(child)) == (ssize_t)sizeof(child));
  close(fds[0]);
  fail_unless(waitpid(pid, &status, 0) == pid);
  fail_unless(WIFEXITED(status) && (WEXITSTATUS(status) == 0));
  /* a generator whose state the child copied, as rand()'s, gives it the
     numbers of its parent */
  fail_unless(memcmp(parent, child, sizeof(parent)) != 0);
}
END_TEST

int
main(void)
{
  Suite *s = suite_create("UNIX_PORT");
  TCase *tc = tcase_create("UNIX_PORT");
  SRunner *sr;
  int number_failed;

  tcase_add_test(tc, test_unix_rand_all_bits);
  tcase_add_test(tc, test_unix_rand_not_inherited);
  suite_add_tcase(s, tc);
  sr = srunner_create(s);
  srunner_run_all(sr, CK_NORMAL);
  number_failed = srunner_ntests_failed(sr);
  srunner_free(sr);
  return (number_failed == 0) ? EXIT_SUCCESS : EXIT_FAILURE;
}
