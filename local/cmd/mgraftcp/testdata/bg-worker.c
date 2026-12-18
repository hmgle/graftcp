/* Test probe for multithreaded background tracees and early leader exit. */
#define _GNU_SOURCE
#include <errno.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <time.h>
#include <unistd.h>

static void sleep_ms(unsigned int ms)
{
	struct timespec ts;

	ts.tv_sec = (time_t)(ms / 1000U);
	ts.tv_nsec = (long)((ms % 1000U) * 1000000UL);
	while (nanosleep(&ts, &ts) < 0 && errno == EINTR)
		;
}

struct worker_arg {
	unsigned int sleep_ms;
	char name[16];
};

static void *worker_thread(void *arg)
{
	struct worker_arg *wa = arg;

	if (wa->name[0] != '\0')
		prctl(PR_SET_NAME, wa->name, 0, 0, 0);
	sleep_ms(wa->sleep_ms);
	return NULL;
}

int main(int argc, char **argv)
{
	if (argc < 3)
		return 2;

	const char *mode = argv[1];
	unsigned int duration_ms = (unsigned int)strtoul(argv[2], NULL, 10);

	if (strcmp(mode, "multi") == 0) {
		pthread_t threads[4];
		struct worker_arg args[4];

		for (int i = 0; i < 4; i++) {
			args[i].sleep_ms = duration_ms;
			snprintf(args[i].name, sizeof(args[i].name), "bg-t%d", i);
			if (pthread_create(&threads[i], NULL, worker_thread, &args[i]) != 0)
				return 3;
		}
		sleep_ms(duration_ms);
		for (int i = 0; i < 4; i++)
			pthread_join(threads[i], NULL);
		return 0;
	}

	if (strcmp(mode, "leader-exit") == 0) {
		pthread_t th;
		struct worker_arg *wa = calloc(1, sizeof(*wa));

		if (wa == NULL)
			return 3;
		wa->sleep_ms = duration_ms;
		snprintf(wa->name, sizeof(wa->name), "bg-survivor");
		if (pthread_create(&th, NULL, worker_thread, wa) != 0)
			return 3;
		pthread_detach(th);
		/* Exit only the thread group leader while the worker keeps running. */
		pthread_exit(NULL);
	}

	return 2;
}
