package ch.admin.bj.swiyu.didtoolbox.cli.jcommander.validator;

import ch.admin.bj.swiyu.didtoolbox.cli.jcommander.CommandParameterNames;
import com.beust.jcommander.IParametersValidator;
import com.beust.jcommander.ParameterException;

import java.util.Map;

public class CreateProofOfPossessionCommandParameterValidator implements IParametersValidator {

    @Override
    public void validate(Map<String, Object> parameters) {
        // Allow help command while using incomplete arguments
        if (parameters.get(CommandParameterNames.PARAM_NAME_LONG_USAGE) != null || parameters.get(CommandParameterNames.PARAM_NAME_SHORT_USAGE) != null) {
            return;
        }
        validateAmbiguousParameters(parameters);
        CommandParametersValidator.validateBoundParameters(parameters);
    }

    private static void validateAmbiguousParameters(Map<String, Object> parameters) {
        var isSigningKeyFileParamSupplied = (
                parameters.get(CommandParameterNames.PARAM_NAME_LONG_SIGNING_KEY_FILE) != null
                        || parameters.get(CommandParameterNames.PARAM_NAME_SHORT_SIGNING_KEY_FILE) != null
        );

        var isAnyOfJksParamsSupplied = (parameters.get(CommandParameterNames.PARAM_NAME_LONG_JKS_FILE) != null
                || parameters.get(CommandParameterNames.PARAM_NAME_SHORT_JKS_FILE) != null)
                || parameters.get(CommandParameterNames.PARAM_NAME_LONG_JKS_ALIAS) != null
                || parameters.get(CommandParameterNames.PARAM_NAME_LONG_JKS_PASSWORD) != null;
        var isAnyOfPrimusParamsSupplied = (parameters.get(CommandParameterNames.PARAM_NAME_LONG_PRIMUS_CREDENTIALS) != null
                || parameters.get(CommandParameterNames.PARAM_NAME_SHORT_PRIMUS_CREDENTIALS) != null)
                || (parameters.get(CommandParameterNames.PARAM_NAME_LONG_PRIMUS_KEYSTORE_ALIAS) != null
                || parameters.get(CommandParameterNames.PARAM_NAME_SHORT_PRIMUS_KEYSTORE_ALIAS) != null)
                || (parameters.get(CommandParameterNames.PARAM_NAME_LONG_PRIMUS_KEYSTORE_PASSWORD) != null);

        if (isSigningKeyFileParamSupplied && isAnyOfJksParamsSupplied
                || isAnyOfJksParamsSupplied && isAnyOfPrimusParamsSupplied
                || isSigningKeyFileParamSupplied && isAnyOfPrimusParamsSupplied) {
            throw new ParameterException("The supplied sources of (signing/verifying) keys are ambiguous. Use one of the relevant options to supply keys");
        }

        if (!isSigningKeyFileParamSupplied && !isAnyOfJksParamsSupplied && !isAnyOfPrimusParamsSupplied) {
            throw new ParameterException("At least one (signing/verifying) keys are expected.");
        }
    }
}
