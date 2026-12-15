package ch.admin.bj.swiyu.didtoolbox.cli.jcommander.validator;

import ch.admin.bj.swiyu.didtoolbox.cli.jcommander.CommandParameterNames;
import com.beust.jcommander.IParametersValidator;
import com.beust.jcommander.ParameterException;

import java.util.Map;

public class CommandParametersValidator implements IParametersValidator {

    @Override
    public void validate(Map<String, Object> parameters) {
        // Allow help command while using incomplete arguments
        if (parameters.get(CommandParameterNames.PARAM_NAME_LONG_USAGE) != null || parameters.get(CommandParameterNames.PARAM_NAME_SHORT_USAGE) != null) {
            return;
        }
        validateAmbiguousParameters(parameters);
        validateBoundParameters(parameters);
    }

    private static void validateAmbiguousParameters(Map<String, Object> parameters) {
        var hasSigningKeyParams = isSigningKeyFileParamSupplied(parameters);
        var hasJksParams = isAnyOfJksParamsSupplied(parameters);
        var hasPrimusParams = isAnyOfPrimusParamsSupplied(parameters);

        if (hasSigningKeyParams && hasJksParams
                || hasJksParams && hasPrimusParams
                || hasSigningKeyParams && hasPrimusParams) {
            throw new ParameterException("The supplied sources of (signing/verifying) keys are ambiguous. Use one of the relevant options to supply keys");
        }
    }

    static void validateBoundParameters(Map<String, Object> parameters) {
        var isJksFileParamSupplied = (parameters.get(CommandParameterNames.PARAM_NAME_LONG_JKS_FILE) != null || parameters.get(CommandParameterNames.PARAM_NAME_SHORT_JKS_FILE) != null);
        var isJksAliasParamSupplied = parameters.get(CommandParameterNames.PARAM_NAME_LONG_JKS_ALIAS) != null;
        var isJksPasswordParamSupplied = parameters.get(CommandParameterNames.PARAM_NAME_LONG_JKS_PASSWORD) != null;

        if (
                (isJksAliasParamSupplied || isJksFileParamSupplied || isJksPasswordParamSupplied) // if any JKS parameter is suppield,
                && (!isJksAliasParamSupplied || !isJksFileParamSupplied || !isJksPasswordParamSupplied) // no JKS parameter is allowed to be missing
        ) {
            throw new ParameterException("The supplied JKS parameter(s) are incomplete. Use one of the relevant options to supply missing parameters");
        }

        var isPrimusCredentialsParamSupplied = (parameters.get(CommandParameterNames.PARAM_NAME_LONG_PRIMUS_CREDENTIALS) != null || parameters.get(CommandParameterNames.PARAM_NAME_SHORT_PRIMUS_CREDENTIALS) != null);
        var isPrimusKeystoreAliasParamSupplied = (parameters.get(CommandParameterNames.PARAM_NAME_LONG_PRIMUS_KEYSTORE_ALIAS) != null || parameters.get(CommandParameterNames.PARAM_NAME_SHORT_PRIMUS_KEYSTORE_ALIAS) != null);
        var isPrimusKeystorePasswordParamSupplied = parameters.get(CommandParameterNames.PARAM_NAME_LONG_PRIMUS_KEYSTORE_PASSWORD) != null;

        if (
                (isPrimusCredentialsParamSupplied && !isPrimusKeystoreAliasParamSupplied)
                || (!isPrimusCredentialsParamSupplied && isPrimusKeystoreAliasParamSupplied)
                || (!isPrimusKeystoreAliasParamSupplied && isPrimusKeystorePasswordParamSupplied)
        ) {
            throw new ParameterException("The supplied Primus parameter(s) are incomplete. Use one of the relevant options to supply missing parameters");
        }
    }

    static boolean isAnyOfJksParamsSupplied(Map<String, Object> parameters) {
        return (parameters.get(CommandParameterNames.PARAM_NAME_LONG_JKS_FILE) != null
            || parameters.get(CommandParameterNames.PARAM_NAME_SHORT_JKS_FILE) != null)
            || parameters.get(CommandParameterNames.PARAM_NAME_LONG_JKS_ALIAS) != null
            || parameters.get(CommandParameterNames.PARAM_NAME_LONG_JKS_PASSWORD) != null;
    }

    static boolean isAnyOfPrimusParamsSupplied(Map<String, Object> parameters) {
        return (parameters.get(CommandParameterNames.PARAM_NAME_LONG_PRIMUS_CREDENTIALS) != null
                || parameters.get(CommandParameterNames.PARAM_NAME_SHORT_PRIMUS_CREDENTIALS) != null)
                || (parameters.get(CommandParameterNames.PARAM_NAME_LONG_PRIMUS_KEYSTORE_ALIAS) != null
                || parameters.get(CommandParameterNames.PARAM_NAME_SHORT_PRIMUS_KEYSTORE_ALIAS) != null)
                || (parameters.get(CommandParameterNames.PARAM_NAME_LONG_PRIMUS_KEYSTORE_PASSWORD) != null);
    }

    static boolean isSigningKeyFileParamSupplied(Map<String, Object> parameters) {
        return parameters.get(CommandParameterNames.PARAM_NAME_LONG_SIGNING_KEY_FILE) != null
                        || parameters.get(CommandParameterNames.PARAM_NAME_SHORT_SIGNING_KEY_FILE) != null;
    }
}