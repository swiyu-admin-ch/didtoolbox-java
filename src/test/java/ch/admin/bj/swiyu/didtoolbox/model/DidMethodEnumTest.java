package ch.admin.bj.swiyu.didtoolbox.model;

import ch.admin.bj.swiyu.didtoolbox.did.model.DidMethodEnum;
import org.junit.jupiter.api.Test;

import java.text.ParseException;

import static org.junit.jupiter.api.Assertions.*;

public class DidMethodEnumTest {

    @Test
    void parse_null_returnsNull() {
        var version = assertDoesNotThrow(() -> DidMethodEnum.parse(null));
        assertEquals(null, version);
    }

    @Test
    void parse_webvhMixedCase_returnsWebvh() {
        var webvhString = "DiD:wEBvH:1.0";
        var version = assertDoesNotThrow(() -> DidMethodEnum.parse(webvhString));
        assertEquals(DidMethodEnum.WEBVH_1_0, version);
    }

    @Test
    void parse_tdwWithWrongVersion_returnsTdw() {
        var tdwString = "DiD:tDw:1.0";
        assertThrowsExactly(ParseException.class, () -> DidMethodEnum.parse(tdwString));
    }

    @Test
    void parse_webvhWithWrongVersion_returnsTdw() {
        var webvhString = "DiD:wEBvH:0.3";
        assertThrowsExactly(ParseException.class, () -> DidMethodEnum.parse(webvhString));
    }

}
