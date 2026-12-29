@{
    ExcludeRules = @(
        # The script talks to a person in a console, in colour
        'PSAvoidUsingWriteHost'
        # Every change goes through Read-Answer, which asks about each one
        'PSUseShouldProcessForStateChangingFunctions'
        # Does not see that the functions use the parameters of the script
        'PSReviewUnusedParameter'
    )
}
