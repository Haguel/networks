package ua.karazin.lab6.server;

public final class SessionExpiredException extends RuntimeException {
    public SessionExpiredException() { super("Session expired; establish a new session"); }
}
