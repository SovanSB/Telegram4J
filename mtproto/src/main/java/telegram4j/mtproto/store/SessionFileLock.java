/*
 * Copyright 2023 Telegram4J
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package telegram4j.mtproto.store;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.channels.FileLock;
import java.nio.channels.OverlappingFileLockException;
import java.nio.charset.StandardCharsets;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.time.Instant;
import java.util.Map;
import java.util.Objects;
import java.util.Queue;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ConcurrentLinkedQueue;
import java.util.concurrent.atomic.AtomicBoolean;
import reactor.util.annotation.Nullable;

/**
 * Keeps a session file to one process at a time.
 *
 * <p> Two clients on one session each keep its state in memory and write it back over each
 * other. For secret chats that is fatal rather than untidy: a sequence number written back by the
 * client that is behind makes the peer look ahead of us, and the chat stops accepting messages.
 *
 * <p> The lock is taken on {@code <session file>.lock}, which records who holds it so that the
 * one turned away can say so. It is an operating system lock, so it goes away with the process
 * however that ends, {@code kill -9} included, and a leftover {@code .lock} file means nothing.
 * The session file itself is not the one locked, because a locked region cannot be written
 * through another handle on Windows, which would stop the store saving what it has just locked.
 *
 * <p> The lock is advisory: it keeps apart the processes that take it, and anything that opens
 * the session file without going through this class is not stopped by it. It is held until
 * {@link #close()}, which the owner must call; one left unclosed keeps the session to this
 * process until the process ends.
 */
public final class SessionFileLock implements AutoCloseable {

    /**
     * Sessions locked by this JVM, each against the token of the lock holding it. A second lock
     * on the same file from the same process is not something the operating system refuses, and
     * closing a channel opened to try one releases every lock this process holds on that file on
     * POSIX systems, so these are turned away before any channel is opened.
     */
    private static final Map<Path, Object> HELD = new ConcurrentHashMap<>();

    /**
     * Channels kept from the garbage collector. A channel opened on a file this process already
     * holds a lock on must not be closed, because closing any descriptor on a file releases every
     * lock this process holds on it; and a collected channel is closed on our behalf, so letting
     * one go is no safer than closing it. Measured on JDK 21: the holder's lock goes away at the
     * next collection. Only {@link OverlappingFileLockException} puts a channel here, so this
     * stays empty.
     */
    private static final Queue<FileChannel> PINNED = new ConcurrentLinkedQueue<>();

    private final Path sessionFile;
    private final Object token;
    private final FileChannel channel;
    private final FileLock lock;
    private final AtomicBoolean closed = new AtomicBoolean();

    private SessionFileLock(Path sessionFile, Object token, FileChannel channel, FileLock lock) {
        this.sessionFile = sessionFile;
        this.token = token;
        this.channel = channel;
        this.lock = lock;
    }

    /** {@return The file the lock for the given session file is taken on} */
    public static Path lockFileOf(Path sessionFile) {
        return sessionFile.resolveSibling(sessionFile.getFileName() + ".lock");
    }

    /**
     * Locks a session file for this process until {@link #close()}.
     *
     * @throws IllegalStateException if the session is in use by another process, or already by
     * this one.
     */
    public static SessionFileLock acquire(Path sessionFile) {
        Path key = canonical(sessionFile);
        Path lockFile = lockFileOf(key);
        Object token = new Object();
        if (HELD.putIfAbsent(key, token) != null) {
            throw inUse(key, lockFile, "this same process (pid "
                    + ProcessHandle.current().pid() + "), which has already opened it");
        }

        FileChannel channel = null;
        try {
            // NOFOLLOW_LINKS, or the truncate below would empty whatever a planted symbolic
            // link points at
            channel = FileChannel.open(lockFile, StandardOpenOption.CREATE,
                    StandardOpenOption.READ, StandardOpenOption.WRITE, LinkOption.NOFOLLOW_LINKS);
            FileLock lock;
            try {
                lock = channel.tryLock();
            } catch (OverlappingFileLockException e) {
                // this file under a name that did not canonicalize to the one it is already held
                // under, a hard link for instance. The channel is neither closed nor dropped, as
                // either would release the lock this process does hold on the file.
                PINNED.add(channel);
                HELD.remove(key, token);
                throw inUse(key, lockFile, "this same process (pid "
                        + ProcessHandle.current().pid()
                        + "), which has already opened it under another name");
            }
            if (lock == null) {
                // held by another process, and only the locks of the process that closes a
                // descriptor are released, so unlike the branch above this one must close its
                // own: it is the path a second client takes on every start
                String holder = describeHolder(channel);
                closeQuietly(channel);
                HELD.remove(key, token);
                throw inUse(key, lockFile, holder);
            }

            channel.truncate(0);
            writeFully(channel, ByteBuffer.wrap(holderRecord().getBytes(StandardCharsets.UTF_8)));
            return new SessionFileLock(key, token, channel, lock);
        } catch (IOException e) {
            // either the open failed and there is nothing to close, or the record could not be
            // written while holding the lock, which is not handed out and so is to be released
            closeQuietly(channel);
            HELD.remove(key, token);
            throw new UncheckedIOException("Failed to lock " + lockFile, e);
        }
    }

    /** {@return The locked session file, as the real path it was resolved to} */
    public Path getSessionFile() {
        return sessionFile;
    }

    /**
     * Releases the lock. The {@code .lock} file stays, which is harmless: others are kept out by
     * the operating system lock on it, not by its existence. A second call does nothing.
     */
    @Override
    public void close() {
        if (!closed.compareAndSet(false, true)) {
            return;
        }
        try {
            lock.release();
        } catch (IOException ignored) {
            // closing the channel releases it anyway
        }
        closeQuietly(channel);
        HELD.remove(sessionFile, token);
    }

    /**
     * The path a session is tracked under: its real path, so that two names for one file, through
     * a symbolic link or in another case on a file system that ignores case, are taken for the
     * same session, and so that both of them lead to one lock file. Before the first run creates
     * the session file only its directory can be resolved, which still covers a link to the
     * directory.
     */
    private static Path canonical(Path sessionFile) {
        Path absolute = sessionFile.toAbsolutePath().normalize();
        Path directory = absolute.getParent();
        Path name = absolute.getFileName();
        if (directory == null || name == null) {
            throw new IllegalArgumentException("Not a session file: " + sessionFile);
        }
        try {
            return absolute.toRealPath();
        } catch (IOException e) {
            try {
                return directory.toRealPath().resolve(name);
            } catch (IOException ignored) {
                // no such directory, or no way through it. Opening the lock file below asks the
                // same of the file system, every component of the path resolved, so it fails too,
                // and with a better message: the name it actually tried and why. Should the
                // directory have appeared in between, it succeeds, which is better still.
                return absolute;
            }
        }
    }

    private static IllegalStateException inUse(Path sessionFile, Path lockFile, String holder) {
        return new IllegalStateException("Session file " + sessionFile + " is already in use by "
                + holder + ".\n"
                + "Two clients on one session overwrite each other's state, which breaks secret chats.\n"
                + "Stop the other one first (see `jps -l`), then start again. The lock is held on "
                + lockFile + " and is released when its process ends, so there is nothing to delete.");
    }

    private static String holderRecord() {
        ProcessHandle self = ProcessHandle.current();
        String main = Objects.requireNonNullElse(System.getProperty("sun.java.command"), "");
        int space = main.indexOf(' ');
        return "pid=" + self.pid() + "\n"
                + "started=" + self.info().startInstant().map(Instant::toString).orElse("unknown") + "\n"
                + "main=" + (space < 0 ? main : main.substring(0, space)) + "\n";
    }

    private static String describeHolder(FileChannel channel) {
        try {
            ByteBuffer buf = ByteBuffer.allocate((int) Math.min(channel.size(), 4096));
            channel.read(buf, 0);
            String pid = null, started = null, main = null;
            for (String line : new String(buf.array(), 0, buf.position(), StandardCharsets.UTF_8).split("\n")) {
                if (line.startsWith("pid=")) pid = line.substring(4).trim();
                else if (line.startsWith("started=")) started = line.substring(8).trim();
                else if (line.startsWith("main=")) main = line.substring(5).trim();
            }
            long holder;
            try {
                holder = Long.parseLong(Objects.requireNonNullElse(pid, ""));
            } catch (NumberFormatException e) {
                return "another process";
            }

            StringBuilder out = new StringBuilder(holder == ProcessHandle.current().pid()
                    ? "this same process" : "another process");
            out.append(": pid ").append(holder);
            if (main != null && !main.isEmpty()) out.append(", ").append(main);
            if (started != null && !started.isEmpty()) out.append(", started ").append(started);
            if (ProcessHandle.of(holder).filter(ProcessHandle::isAlive).isEmpty()) {
                // the record is written just after the lock is taken, so a holder caught between
                // the two leaves the record of the one before it on show
                out.append(" (not running, so this record is the previous holder's)");
            }
            return out.toString();
        } catch (IOException e) {
            return "another process";
        }
    }

    private static void writeFully(FileChannel channel, ByteBuffer buf) throws IOException {
        for (long position = 0; buf.hasRemaining(); ) {
            int writtenBytes = channel.write(buf, position);
            if (writtenBytes == 0) {
                throw new IOException("writeFully: Zero written bytes for non-empty buffer");
            }
            position += writtenBytes;
        }
    }

    private static void closeQuietly(@Nullable FileChannel channel) {
        if (channel != null) {
            try {
                channel.close();
            } catch (IOException ignored) {
            }
        }
    }
}
