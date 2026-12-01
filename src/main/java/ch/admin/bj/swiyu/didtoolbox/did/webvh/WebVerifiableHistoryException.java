package ch.admin.bj.swiyu.didtoolbox.did.webvh;

import java.io.Serial;

public class WebVerifiableHistoryException extends Exception {
    @Serial
    private static final long serialVersionUID = 1029471047814458710L;

    public WebVerifiableHistoryException(String message) {
        super(message);
    }

    public WebVerifiableHistoryException(Exception e) {
        super(e);
    }

    public WebVerifiableHistoryException(String message, Throwable cause) {
        super(message, cause);
    }

}
