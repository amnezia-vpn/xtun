#include "spawn.h"
#include "util/os_error.h"
#include "util/pipe.h"
#include "util/result.h"
#include "xtun.h"

#include <fcntl.h>
#include <sys/wait.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <vector>

namespace libxtun::spawn
{
    ResultXtunText<std::string> run(const char *binary, const std::vector<std::string> &args, const std::string &input)
    {
        const auto failed = [binary](const std::string &reason) {
            return fail(LIBXTUN_ERR_SYSTEM, std::string(binary) + " " + reason);
        };

        auto feed = Pipe::create();
        auto collect = Pipe::create();
        if (!feed || !collect) {
            return failed("cannot be started: cannot create pipes: " + osError(errno));
        }

        // input must fit the pipe buffer (64 KiB on Linux), raise it with F_SETPIPE_SZ for larger input
        if (::fcntl(feed->writeFd.get(), F_SETFL, O_NONBLOCK) != 0) {
            return failed("cannot be started: cannot make its input pipe non-blocking: " + osError(errno));
        }
        if (::write(feed->writeFd.get(), input.data(), input.size()) != static_cast<ssize_t>(input.size())) {
            return failed("cannot be started: its input of " + std::to_string(input.size())
                          + " bytes does not fit the pipe");
        }
        feed->writeFd.close();

        SpawnActions actions;
        if (!actions.dup2(feed->readFd.get(), STDIN_FILENO) || !actions.dup2(collect->writeFd.get(), STDOUT_FILENO)
            || !actions.dup2(collect->writeFd.get(), STDERR_FILENO)) {
            return failed("cannot be started: cannot redirect its input and output");
        }

        std::vector<char *> argv;
        argv.reserve(args.size() + 2);
        argv.push_back(const_cast<char *>(binary));
        for (const std::string &arg : args) {
            argv.push_back(const_cast<char *>(arg.c_str()));
        }
        argv.push_back(nullptr);

        pid_t child = -1;
        std::array<char *, 1> env = { nullptr };
        if (const int rc = ::posix_spawn(&child, binary, actions.get(), nullptr, argv.data(), env.data()); rc != 0) {
            return failed("cannot be started: " + osError(rc));
        }

        feed->readFd.close();
        collect->writeFd.close();

        std::string output;
        std::array<char, 512> buffer {};
        ssize_t received = 0;
        while ((received = ::read(collect->readFd.get(), buffer.data(), buffer.size())) > 0) {
            output.append(buffer.data(), static_cast<std::size_t>(received));
        }

        int status = 0;
        pid_t r;
        do {
            r = ::waitpid(child, &status, 0);
        } while (r == -1 && errno == EINTR);

        if (r < 0) {
            return failed("cannot be waited for: " + osError(errno));
        }
        if (!WIFEXITED(status)) {
            return failed("was killed by signal " + std::to_string(WTERMSIG(status)));
        }
        if (WEXITSTATUS(status) != 0) {
            output.erase(output.find_last_not_of(" \n") + 1);
            std::replace(output.begin(), output.end(), '\n', ' ');
            return failed("exited with code " + std::to_string(WEXITSTATUS(status))
                          + (output.empty() ? "" : ": " + output));
        }
        return output;
    }
}
